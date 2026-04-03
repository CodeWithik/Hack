const express = require('express');
const path = require('path');
const fetch = require('node-fetch');
require('dotenv').config();
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Enhanced URL validation
function isValidUrl(string) {
    try {
        const url = new URL(string);
        return url.protocol === 'http:' || url.protocol === 'https:';
    } catch (err) {
        return false;
    }
}

// Extract domain from URL
function extractDomain(url) {
    try {
        const urlObj = new URL(url);
        return urlObj.hostname;
    } catch {
        const match = url.match(/^(?:https?:\/\/)?(?:[^@\n]+@)?(?:www\.)?([^:\/\n?]+)/im);
        return match ? match[1] : url;
    }
}

// Check for suspicious patterns
function checkSuspiciousPatterns(url) {
    const patterns = {
        ipAddress: /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/,
        hexEncoding: /%[0-9A-Fa-f]{2}/g,
        doubleSlash: /\/\//g,
        atSymbol: /@/g,
        tooManyDots: /\.{3,}/g,
        suspiciousKeywords: /(login|secure|verify|account|bank|paypal|update|password|confirm)/gi,
        shorteners: /(bit\.ly|tinyurl|goo\.gl|ow\.ly|is\.gd|buff\.ly|shorturl)/gi
    };

    const domain = extractDomain(url);
    const results = [];

    if (patterns.ipAddress.test(domain)) {
        results.push('IP Address detected');
    }
    
    if ((url.match(patterns.hexEncoding) || []).length > 3) {
        results.push('Hex encoding detected');
    }
    
    if ((url.match(patterns.doubleSlash) || []).length > 1) {
        results.push('Multiple slashes detected');
    }
    
    if (patterns.atSymbol.test(url)) {
        results.push('@ symbol detected');
    }
    
    if (patterns.tooManyDots.test(url)) {
        results.push('Too many dots detected');
    }
    
    const keywords = url.match(patterns.suspiciousKeywords);
    if (keywords && keywords.length > 0) {
        results.push(`Suspicious keywords: ${keywords.slice(0, 3).join(', ')}`);
    }
    
    if (patterns.shorteners.test(url)) {
        results.push('URL shortener detected');
    }

    return results;
}

// Get verdict based on score
function getVerdict(score) {
    if (score >= 8) return { level: 'HIGH', emoji: '🚨', color: '#ff4757', text: 'High Risk - Avoid this URL' };
    if (score >= 5) return { level: 'MEDIUM', emoji: '⚠️', color: '#ffa502', text: 'Medium Risk - Proceed with caution' };
    if (score >= 3) return { level: 'LOW', emoji: '📊', color: '#ffd32a', text: 'Low Risk - Generally safe' };
    return { level: 'SAFE', emoji: '✅', color: '#00ff88', text: 'Safe - No threats detected' };
}

// VirusTotal API Integration
async function scanWithVirusTotal(url) {
    try {
        const encodedUrl = encodeURIComponent(url);
        
        // First, get URL ID
        const response = await fetch('https://www.virustotal.com/api/v3/urls', {
            method: 'POST',
            headers: {
                'x-apikey': VIRUSTOTAL_API_KEY,
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: `url=${encodedUrl}`
        });

        if (!response.ok) {
            throw new Error(`VirusTotal API error: ${response.status}`);
        }

        const data = await response.json();
        const urlId = Buffer.from(url).toString('base64').replace(/=/g, '');
        
        // Wait a moment and get analysis results
        await new Promise(resolve => setTimeout(resolve, 3000));
        
        const analysisResponse = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
            headers: {
                'x-apikey': VIRUSTOTAL_API_KEY
            }
        });

        if (!analysisResponse.ok) {
            throw new Error(`Analysis fetch error: ${analysisResponse.status}`);
        }

        const analysisData = await analysisResponse.json();
        return analysisData.data.attributes.last_analysis_stats;
        
    } catch (error) {
        console.error('VirusTotal scan error:', error);
        return null;
    }
}

// Calculate risk score with VirusTotal data
function calculateRiskScore(url, suspiciousPatterns, virusTotalStats = null) {
    let score = 0;
    const domain = extractDomain(url);
    
    // Basic scoring
    if (url.length > 100) score += 3;
    else if (url.length > 50) score += 2;
    else if (url.length > 75) score += 1;
    
    // Pattern based scoring
    if (suspiciousPatterns.includes('IP Address detected')) score += 4;
    if (suspiciousPatterns.includes('Hex encoding detected')) score += 3;
    if (suspiciousPatterns.includes('Multiple slashes detected')) score += 2;
    if (suspiciousPatterns.includes('@ symbol detected')) score += 2;
    if (suspiciousPatterns.includes('Too many dots detected')) score += 2;
    if (suspiciousPatterns.includes('URL shortener detected')) score += 3;
    
    if (suspiciousPatterns.some(p => p.includes('Suspicious keywords'))) {
        score += 3;
    }
    
    const subdomainCount = (domain.match(/\./g) || []).length;
    if (subdomainCount > 2) score += 2;
    
    // VirusTotal scoring
    if (virusTotalStats) {
        const { malicious, suspicious } = virusTotalStats;
        
        if (malicious > 5) score += 10;
        else if (malicious > 2) score += 7;
        else if (malicious > 0) score += 5;
        
        if (suspicious > 5) score += 4;
        else if (suspicious > 2) score += 2;
    }
    
    return Math.min(10, score);
}

// Main analysis function
async function analyzeURL(url) {
    const steps = [];
    const startTime = Date.now();
    
    steps.push("[*] Starting advanced URL analysis...");
    
    // Step 1: URL Validation
    steps.push("[*] Validating URL format...");
    
    if (!isValidUrl(url) && !url.includes('.')) {
        steps.push("[!] Invalid URL format");
        return {
            steps,
            risk: 0,
            verdict: getVerdict(0),
            suspiciousPatterns: [],
            metadata: {
                domain: 'Unknown',
                isValid: false,
                analysisTime: Date.now() - startTime
            }
        };
    }
    
    steps.push("[OK] URL format is valid");
    
    // Step 2: Extract domain
    steps.push("[*] Extracting domain information...");
    const domain = extractDomain(url);
    steps.push(`[OK] Domain: ${domain}`);
    
    // Step 3: Check for suspicious patterns
    steps.push("[*] Scanning for suspicious patterns...");
    const suspiciousPatterns = checkSuspiciousPatterns(url);
    
    if (suspiciousPatterns.length > 0) {
        suspiciousPatterns.forEach(pattern => {
            steps.push(`[!] ${pattern}`);
        });
    } else {
        steps.push("[OK] No suspicious patterns detected");
    }
    
    // Step 4: VirusTotal Scan
    steps.push("[*] Scanning with VirusTotal...");
    let virusTotalStats = null;
    
    try {
        virusTotalStats = await scanWithVirusTotal(url);
        
        if (virusTotalStats) {
            const { malicious, suspicious, harmless, undetected } = virusTotalStats;
            steps.push(`[OK] VirusTotal Results:`);
            steps.push(`    ✅ Harmless: ${harmless}`);
            steps.push(`    ⚠️ Suspicious: ${suspicious}`);
            steps.push(`    🚨 Malicious: ${malicious}`);
            steps.push(`    ❓ Undetected: ${undetected}`);
        } else {
            steps.push("[!] VirusTotal scan failed, using local analysis");
        }
    } catch (error) {
        steps.push(`[!] VirusTotal error: ${error.message}`);
    }
    
    // Step 5: Calculate risk score
    steps.push("[*] Calculating risk score...");
    const riskScore = calculateRiskScore(url, suspiciousPatterns, virusTotalStats);
    steps.push(`[OK] Risk score: ${riskScore}/10`);
    
    // Step 6: Get verdict
    steps.push("[*] Generating security verdict...");
    const verdict = getVerdict(riskScore);
    steps.push(`[OK] Verdict: ${verdict.level} ${verdict.emoji}`);
    
    // Step 7: Additional checks
    steps.push("[*] Performing additional checks...");
    
    if (url.startsWith('https://')) {
        steps.push("[OK] HTTPS secured connection");
    } else {
        steps.push("[!] HTTP connection (not secure)");
    }
    
    if (domain.length < 5) {
        steps.push("[!] Very short domain name");
    }
    
    const unusualChars = domain.match(/[^a-z0-9.-]/gi);
    if (unusualChars) {
        steps.push(`[!] Unusual characters in domain: ${unusualChars.join('')}`);
    }
    
    steps.push("[*] Analysis complete!");
    
    // Metadata
    const metadata = {
        domain: domain,
        isValid: true,
        analysisTime: Date.now() - startTime,
        timestamp: new Date().toISOString(),
        urlLength: url.length,
        hasHttps: url.startsWith('https://'),
        suspiciousPatternsCount: suspiciousPatterns.length,
        virusTotal: virusTotalStats
    };
    
    return {
        steps,
        risk: riskScore,
        verdict,
        suspiciousPatterns,
        metadata,
        virusTotalStats
    };
}

// API endpoint
app.post('/analyze', async (req, res) => {
    try {
        const { url } = req.body;
        
        if (!url || url.trim() === '') {
            return res.status(400).json({
                error: "URL is required",
                steps: ["[!] Error: No URL provided"]
            });
        }
        
        const analysis = await analyzeURL(url);
        res.json(analysis);
        
    } catch (error) {
        console.error('Analysis error:', error);
        res.status(500).json({
            error: "Analysis failed",
            details: error.message,
            steps: ["[!] Error: Analysis failed", `[*] Details: ${error.message}`]
        });
    }
});

// Health check
app.get('/health', (req, res) => {
    res.json({ 
        status: 'OK',
        service: 'Cyber Analyzer',
        version: '1.0.0',
        virusTotal: VIRUSTOTAL_API_KEY ? 'Connected' : 'Not Configured',
        timestamp: new Date().toISOString()
    });
});

// Serve index.html for all other routes
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start server
app.listen(PORT, () => {
    console.log(`
    🚀 Cyber Analyzer Server Started!
    📍 Port: ${PORT}
    🌐 URL: http://localhost:${PORT}
    🛡️ VirusTotal: ${VIRUSTOTAL_API_KEY ? 'Connected ✓' : 'Not Configured ✗'}
    ⏰ Time: ${new Date().toLocaleTimeString()}
    `);
});