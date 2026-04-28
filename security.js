const crypto = require('crypto');
const SECRET = process.env.SYSTEM_INTEGRITY_SECRET || null;
const SIGNATURE_SECRET = process.env.SIGNATURE_SECRET || null;

// Force use of env variables in production
if (!SECRET || !SIGNATURE_SECRET) {
    if (process.env.NODE_ENV === 'production') {
        console.error('FATAL: SYSTEM_INTEGRITY_SECRET and SIGNATURE_SECRET must be set in production');
        process.exit(1);
    }
    console.warn('WARNING: Using default secrets - NOT PRODUCTION READY');
}

/**
 * Creates a tamper-proof HMAC seal for any data object
 */
const generateSeal = (data) => {
    // Canonicalize: Sort keys so the hash is always consistent
    const sorted = Object.keys(data).sort().reduce((acc, key) => {
        acc[key] = data[key];
        return acc;
    }, {});
    return crypto.createHmac('sha256', SECRET || 'dev-secret').update(JSON.stringify(sorted)).digest('hex');
};

const verifySeal = (data, seal) => {
    try {
        const freshSeal = generateSeal(data);
        return crypto.timingSafeEqual(Buffer.from(freshSeal), Buffer.from(seal));
    } catch (e) {
        return false;
    }
};

/**
 * Signs a request/response for client verification
 */
const signRequest = (data) => {
    const timestamp = Date.now();
    const payload = JSON.stringify({ ...data, timestamp });
    const signature = crypto.createHmac('sha256', SIGNATURE_SECRET || 'dev-sig-secret').update(payload).digest('hex');
    return signature;
};

/**
 * Client verifies the server's signature
 */
const verifySignature = (data, signature, maxAge = 5 * 60 * 1000) => {
    try {
        if (!data.timestamp || Date.now() - data.timestamp > maxAge) return false;
        const freshSig = crypto.createHmac('sha256', SIGNATURE_SECRET || 'dev-sig-secret').update(JSON.stringify(data)).digest('hex');
        return crypto.timingSafeEqual(Buffer.from(freshSig), Buffer.from(signature));
    } catch (e) {
        return false;
    }
};

module.exports = { generateSeal, verifySeal, signRequest, verifySignature };
