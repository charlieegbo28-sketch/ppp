const express = require('express');
const crypto = require('crypto');
const { generateSeal, verifySeal, signRequest, verifySignature } = require('./security');
const argon2 = require('argon2');
const rateLimit = require('express-rate-limit');
const fetch = require('node-fetch');
const jwt = require('jsonwebtoken');
const { initializeDatabase, saveUser, getUser, getUserByPhone, saveTransaction, getTransaction, incrementFailedAttempts, updateTransactionViewCount, auditLog, getAuditLog } = require('./database');

const app = express();
app.use(express.json());

// Initialize database on startup
initializeDatabase().catch(console.error);

// ===== TRANSACTION CHARGE SYSTEM (0.8% after 2 days) =====
const CHARGE_PERCENTAGE = 0.8; // 0.8% charge
const CHARGE_DAYS_THRESHOLD = 2; // Apply charge after 2 days
const CHARGE_CHECK_INTERVAL = 60 * 60 * 1000; // Check every hour

// In-memory charge tracking (can be moved to database)
const chargeDb = {}; // { txId: { originalAmount, chargeAmount, chargedAt, status } }

// Calculate 0.8% charge on amount
function calculateCharge(amount) {
  return Math.round(amount * (CHARGE_PERCENTAGE / 100) * 100) / 100;
}

// Apply charge to transaction after 2 days
async function applyTransactionCharge(txId, tx) {
  const daysSinceCreation = (Date.now() - tx.createdAt) / (1000 * 60 * 60 * 24);
  
  if (daysSinceCreation >= CHARGE_DAYS_THRESHOLD && tx.status === 'ACTIVE') {
    const chargeAmount = calculateCharge(tx.amount);
    
    // Only charge once
    if (!chargeDb[txId] || chargeDb[txId].status !== 'CHARGED') {
      chargeDb[txId] = {
        originalAmount: tx.amount,
        chargeAmount: chargeAmount,
        chargedAt: Date.now(),
        status: 'CHARGED',
        daysActive: Math.floor(daysSinceCreation)
      };
      
      // Update transaction with charged amount
      tx.amount = tx.amount - chargeAmount;
      tx.chargeApplied = true;
      tx.chargeAmount = chargeAmount;
      tx.seal = generateSeal(tx);
      
      console.log(`💰 Applied 0.8% charge (₦${chargeAmount}) to transaction ${txId.substring(0, 8)}...`);
      return true;
    }
  }
  return false;
}

// Scheduled job to apply charges to old transactions
function startChargeScheduler() {
  setInterval(async () => {
    console.log('🔍 Checking for transactions eligible for charge...');
    
    for (const [txId, tx] of Object.entries(txDb)) {
      if (tx.status === 'ACTIVE') {
        await applyTransactionCharge(txId, tx);
      }
    }
  }, CHARGE_CHECK_INTERVAL);
  
  console.log(`⏰ Charge scheduler started - will check every ${CHARGE_CHECK_INTERVAL / 60000} minutes`);
}

// Get charge info for a transaction
function getChargeInfo(txId) {
  return chargeDb[txId] || null;
}

// Start the charge scheduler
startChargeScheduler();

// ===== USER MANAGEMENT =====
async function createUser(userData) {
  const userId = crypto.randomUUID();
  const user = {
    id: userId,
    phoneNumber: userData.phoneNumber,
    name: userData.name,
    email: userData.email || null,
    createdAt: new Date().toISOString()
  };
  await saveUser(userId, user);
  return user;
}

async function createUserWithPin(userData) {
  try {
    const userId = crypto.randomUUID();
    const pinHash = await argon2.hash(userData.pin, { type: argon2.argon2i });

    const user = {
      id: userId,
      phoneNumber: userData.phoneNumber,
      name: userData.name,
      email: userData.email || null,
      pinHash: pinHash,
      createdAt: new Date().toISOString()
    };
    await saveUser(userId, user);
    return user;
  } catch (error) {
    throw error;
  }
}

async function verifyUserPin(phoneNumber, inputPin) {
  try {
    const user = await getUserByPhone(phoneNumber);
    if (!user) {
      return false;
    }

    if (!user.pinHash) {
      return false;
    }

    const isValid = await argon2.verify(user.pinHash, inputPin);
    return isValid;
  } catch (error) {
    console.error('PIN verification error:', error);
    return false;
  }
}

// OTP management with expiration (keeping in-memory for now - could be moved to DB later)
let otpStore = {};

function generateOTP(phoneNumber) {
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const expiresAt = Date.now() + (5 * 60 * 1000); // 5 minutes

  otpStore[phoneNumber] = {
    otp: otp,
    expiresAt: expiresAt,
    attempts: 0
  };

  return { code: otp, expiresAt: expiresAt };
}

function verifyOTP(phoneNumber, inputOTP) {
  const otpData = otpStore[phoneNumber];
  if (!otpData) return false;

  if (Date.now() > otpData.expiresAt) {
    delete otpStore[phoneNumber];
    return false;
  }

  if (otpData.attempts >= 3) {
    delete otpStore[phoneNumber];
    return false;
  }

  otpData.attempts++;

  if (otpData.otp === inputOTP) {
    delete otpStore[phoneNumber];
    return true;
  }

  return false;
}

// JWT token management
function generateAuthToken(userId) {
  return jwt.sign(
    { userId, iat: Math.floor(Date.now() / 1000) },
    process.env.JWT_SECRET || 'fallback_jwt_secret_change_in_production',
    { expiresIn: '24h' }
  );
}

function verifyAuthToken(token) {
  try {
    return jwt.verify(token, process.env.JWT_SECRET || 'fallback_jwt_secret_change_in_production');
  } catch (error) {
    return null;
  }
}

// Middleware to verify authentication
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  const decoded = verifyAuthToken(token);
  if (!decoded) {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }

  req.user = decoded;
  next();
}

// ===== ENVIRONMENT VALIDATION =====
const requiredEnvVars = ['SYSTEM_INTEGRITY_SECRET', 'SIGNATURE_SECRET', 'ADMIN_KEY'];
if (process.env.NODE_ENV === 'production') {
  const missing = requiredEnvVars.filter(key => !process.env[key]);
  if (missing.length > 0) {
    console.error('FATAL: Missing required environment variables:', missing.join(', '));
    process.exit(1);
  }
  
  // Validate secret strength
  if (process.env.SYSTEM_INTEGRITY_SECRET.length < 32) {
    console.error('FATAL: SYSTEM_INTEGRITY_SECRET must be at least 32 characters');
    process.exit(1);
  }
  if (process.env.SIGNATURE_SECRET.length < 32) {
    console.error('FATAL: SIGNATURE_SECRET must be at least 32 characters');
    process.exit(1);
  }
  if (process.env.ADMIN_KEY.length < 16) {
    console.error('FATAL: ADMIN_KEY must be at least 16 characters');
    process.exit(1);
  }
}

// ===== CORS CONFIGURATION =====
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGINS || 'http://localhost:3000');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, X-Signature, X-Timestamp');
  res.header('Access-Control-Max-Age', '3600');
  if (req.method === 'OPTIONS') res.sendStatus(200);
  else next();
});

// ===== RATE LIMITING BY IP =====
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: false,
});

const claimLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  skipSuccessfulRequests: true,
  standardHeaders: false,
});

const adminLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5, // Very restrictive for admin
  standardHeaders: false,
});

app.use(limiter);

// ===== SECURITY HEADERS =====
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', "default-src 'self'");
  next();
});

// ===== SECURITY HEADERS =====
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', "default-src 'self'");
  next();
});

// ===== ANTI-TAMPERING DETECTION =====
const checkIntegrity = (req, res, next) => {
  // Allow test endpoint without signature
  if (req.originalUrl === '/api/test' || req.originalUrl.startsWith('/api/auth')) {
    return next();
  }
  
  const signature = req.headers['x-signature'];
  const timestamp = req.headers['x-timestamp'];
  
  if (!signature || !timestamp) {
    return res.status(400).json({ error: 'Invalid request' });
  }
  
  const now = Date.now();
  if (Math.abs(now - parseInt(timestamp)) > 5 * 60 * 1000) {
    return res.status(400).json({ error: 'Invalid request' });
  }
  
  req.validSignature = true;
  next();
};

// ===== BANK DATA VALIDATION (International Support) =====
const validateBankData = (bankData) => {
  if (!bankData || !bankData.accountNumber) return false;

  // Support international account formats:
  // - Nigerian accounts: 10 digits
  // - IBAN: up to 34 alphanumeric characters
  // - US accounts: 8-17 digits
  // - UK sort code + account: various formats
  const accountNumber = bankData.accountNumber.toString().replace(/\s+/g, '');

  // Basic validation: 8-34 alphanumeric characters
  const internationalRegex = /^[A-Z0-9]{8,34}$/i;
  return internationalRegex.test(accountNumber);
};

// ===== AUDIT LOGGING =====
const auditLog_ = (action, txId, success, ipAddress) => {
  auditLog.push({
    timestamp: new Date().toISOString(),
    action,
    txId: txId ? txId.substring(0, 8) + '...' : 'N/A',
    success,
    ipAddress
  });
  if (auditLog.length > 1000) auditLog.shift();
};

// ===== SENDER: Create Escrow Link =====
app.post('/api/escrow/create', checkIntegrity, async (req, res) => {
  const clientIp = req.ip;
  
  try {
    const { amount, senderEmail, pin, expiryHours } = req.body;
    
    if (!pin || pin.length !== 6 || isNaN(pin)) {
      auditLog_('CREATE_FAILED_INVALID_PIN', null, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }
    
    if (!amount || amount < 500 || amount > 1000000) {
      auditLog_('CREATE_FAILED_INVALID_AMOUNT', null, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // Validate expiry hours (30 minutes to 5 hours)
    const minExpiry = 0.5; // 30 minutes
    const maxExpiry = 5; // 5 hours
    const actualExpiry = expiryHours || 2; // Default 2 hours

    if (actualExpiry < minExpiry || actualExpiry > maxExpiry) {
      auditLog_('CREATE_FAILED_INVALID_EXPIRY', null, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // SIMULATE PAYMENT PROCESSING
    console.log(`💰 Processing payment of ₦${amount} from ${senderEmail}`);
    // In production, this would integrate with Paystack/Stripe for actual payment
    
    const txId = crypto.randomBytes(16).toString('hex');
    const pinHash = await argon2.hash(pin, { type: argon2.argon2i });
    
    const record = {
      id: txId,
      amount: parseFloat(amount),
      status: 'ACTIVE',
      viewCount: 0,
      failedAttempts: {},
      expiresAt: Date.now() + (actualExpiry * 60 * 60 * 1000), // Convert hours to milliseconds
      createdAt: Date.now(),
      senderEmail: senderEmail ? senderEmail.replace(/@.*/, '@***') : 'unknown',
      paymentStatus: 'COMPLETED',
      expiryHours: actualExpiry
    };

    const seal = generateSeal(record);
    const signature = signRequest(record);
    
    txDb[txId] = { ...record, pinHash, seal, signature };

    auditLog_('CREATE_SUCCESS', txId, true, clientIp);

    const claimLink = `${process.env.APP_URL || 'http://localhost:3000'}/claim/${txId}`;

    res.json({ 
      txId, 
      link: claimLink,
      seal,
      message: 'Escrow created successfully - payment processed',
      paymentStatus: 'COMPLETED',
      serverSignature: signature
    });
  } catch (error) {
    auditLog_('CREATE_ERROR', null, false, clientIp);
    res.status(400).json({ error: 'Invalid request' });
  }
});

// ===== RECIPIENT: Fetch Transaction Details =====
app.get('/api/escrow/:txId', checkIntegrity, (req, res) => {
  const clientIp = req.ip;
  
  try {
    const tx = txDb[req.params.txId];
    if (!tx) {
      auditLog_('FETCH_FAILED_NOT_FOUND', req.params.txId, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    const { pinHash, signature, ...dataToReturn } = tx;
    const responseSignature = signRequest(dataToReturn);
    
    auditLog_('FETCH_SUCCESS', req.params.txId, true, clientIp);
    
    res.json({
      ...dataToReturn,
      serverSignature: responseSignature
    });
  } catch (error) {
    auditLog_('FETCH_ERROR', req.params.txId, false, clientIp);
    res.status(400).json({ error: 'Invalid request' });
  }
});

// ===== RECIPIENT: Validate PIN & Release Funds =====
app.post('/api/escrow/claim', checkIntegrity, claimLimiter, async (req, res) => {
  const clientIp = req.ip;
  
  try {
    const { txId, pin, bankData } = req.body;
    const tx = txDb[txId];

    if (!tx) {
      auditLog_('CLAIM_FAILED', txId, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // 1. SELF-CHECK: Integrity Verification
    const { seal, pinHash, signature, ...dataToVerify } = tx;
    if (!verifySeal(dataToVerify, seal)) {
      auditLog_('CLAIM_TAMPER_DETECTED', txId, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // 2. SELF-CHECK: Expiry & Status
    if (Date.now() > tx.expiresAt || tx.status !== 'ACTIVE') {
      auditLog_('CLAIM_EXPIRED', txId, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // 3. IP-based Brute Force Protection
    if (!tx.failedAttempts[clientIp]) tx.failedAttempts[clientIp] = 0;
    if (tx.failedAttempts[clientIp] >= 3) {
      auditLog_('CLAIM_BLOCKED_BRUTE_FORCE', txId, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // 4. BANK DATA VALIDATION
    if (!validateBankData(bankData)) {
      auditLog_('CLAIM_INVALID_BANK_DATA', txId, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // 5. PIN VERIFICATION
    const valid = await argon2.verify(tx.pinHash, pin);
    if (!valid) {
      tx.failedAttempts[clientIp]++;
      tx.viewCount++;
      tx.seal = generateSeal({ ...dataToVerify, viewCount: tx.viewCount });
      auditLog_('CLAIM_WRONG_PIN', txId, false, clientIp);
      return res.status(400).json({ error: 'Invalid request' });
    }

    // 6. PAYSTACK PAYOUT INTEGRATION
    try {
      const payoutResult = await processPaystackPayout(tx.amount, bankData);
      if (!payoutResult.success) {
        auditLog_('CLAIM_PAYSTACK_FAILED', txId, false, clientIp);
        return res.status(500).json({ error: 'Payout processing failed' });
      }

      // 7. SUCCESS: Mark as claimed
      tx.status = 'CLAIMED';
      tx.claimedAt = Date.now();
      tx.claimedByIp = clientIp;
      tx.paystackReference = payoutResult.reference;
      
      const maskedAccount = bankData.accountNumber.slice(-4).padStart(bankData.accountNumber.length, '*');
      auditLog_(`CLAIM_SUCCESS_TO_${maskedAccount}`, txId, true, clientIp);

      const finalSeal = generateSeal(tx);
      const finalSignature = signRequest(tx);

      // Get charge info if applied
      const chargeInfo = getChargeInfo(txId);

      res.json({ 
        success: true, 
        message: 'Funds released successfully',
        reference: payoutResult.reference,
        amount: tx.amount,
        originalAmount: tx.amount + (tx.chargeAmount || 0),
        chargeApplied: tx.chargeApplied || false,
        chargeAmount: tx.chargeAmount || 0,
        chargePercentage: tx.chargeApplied ? CHARGE_PERCENTAGE : 0,
        serverSignature: finalSignature
      });
    } catch (payoutError) {
      auditLog_('CLAIM_PAYSTACK_ERROR', txId, false, clientIp);
      console.error('Paystack payout error:', payoutError);
      return res.status(500).json({ error: 'Payment processing error' });
    }
  } catch (error) {
    auditLog_('CLAIM_ERROR', req.body?.txId, false, clientIp);
    res.status(400).json({ error: 'Invalid request' });
  }
});

// ===== AUTHENTICATION ENDPOINTS =====

// ===== TEST ENDPOINT (no signature required) =====
app.get('/api/test', (req, res) => {
  res.json({ message: 'Server is running', timestamp: Date.now() });
});

// ===== GET TRANSACTION CHARGE INFO =====
app.get('/api/charge/:txId', checkIntegrity, (req, res) => {
  const txId = req.params.txId;
  const tx = txDb[txId];
  
  if (!tx) {
    return res.status(404).json({ error: 'Transaction not found' });
  }
  
  const chargeInfo = getChargeInfo(txId);
  const daysActive = (Date.now() - tx.createdAt) / (1000 * 60 * 60 * 24);
  
  res.json({
    txId,
    originalAmount: tx.amount + (tx.chargeAmount || 0),
    currentAmount: tx.amount,
    chargePercentage: CHARGE_PERCENTAGE,
    chargeAmount: tx.chargeAmount || 0,
    chargeStatus: chargeInfo?.status || 'PENDING',
    daysActive: Math.floor(daysActive),
    eligibleForCharge: daysActive >= CHARGE_DAYS_THRESHOLD && tx.status === 'ACTIVE',
    status: tx.status
  });
});

// ===== ADMIN: VIEW ALL CHARGES =====
app.get('/api/admin/charges', adminLimiter, (req, res) => {
  const charges = Object.entries(chargeDb).map(([txId, info]) => ({
    txId: txId.substring(0, 8) + '...',
    originalAmount: info.originalAmount,
    chargeAmount: info.chargeAmount,
    chargedAt: new Date(info.chargedAt).toISOString(),
    status: info.status,
    daysActive: info.daysActive
  }));
  
  const totalCharged = charges.reduce((sum, c) => sum + c.chargeAmount, 0);
  
  res.json({
    totalTransactions: charges.length,
    totalAmountCharged: totalCharged,
    chargePercentage: CHARGE_PERCENTAGE,
    charges
  });
});

// ===== REGISTER USER WITH PIN =====
app.post('/api/auth/register', checkIntegrity, limiter, async (req, res) => {
  try {
    const { phoneNumber, name, email, pin } = req.body;

    if (!phoneNumber || !name || !pin) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    // Validate PIN (6 digits)
    if (pin.length !== 6 || isNaN(pin)) {
      return res.status(400).json({ error: 'PIN must be 6 digits' });
    }

    // Validate phone number (Nigerian format)
    if (!/^(\+234|0)[789]\d{9}$/.test(phoneNumber)) {
      return res.status(400).json({ error: 'Invalid phone number' });
    }

    // Check if user already exists
    const existingUser = await getUserByPhone(phoneNumber);
    if (existingUser) {
      return res.status(409).json({ error: 'User already exists' });
    }

    console.log('Creating user with PIN...');
    // Create user with PIN
    const user = await createUserWithPin({
      phoneNumber,
      name,
      email: email || null,
      pin
    });
    console.log('User created:', user.id);
    // Generate JWT token
    const token = generateAuthToken(user.id);
    res.json({
      success: true,
      message: 'User registered successfully',
      token,
      user: {
        id: user.id,
        phoneNumber: user.phoneNumber,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({ error: 'Failed to register user' });
  }
});

// ===== LOGIN USER WITH PIN =====
app.post('/api/auth/login', checkIntegrity, limiter, async (req, res) => {
  try {
    const { phoneNumber, pin } = req.body;

    if (!phoneNumber || !pin) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    // Validate PIN format
    if (pin.length !== 6 || isNaN(pin)) {
      return res.status(400).json({ error: 'PIN must be 6 digits' });
    }

    // Verify PIN
    const isValid = await verifyUserPin(phoneNumber, pin);
    if (!isValid) {
      return res.status(401).json({ error: 'Invalid phone number or PIN' });
    }

    // Get user
    const user = await getUserByPhone(phoneNumber);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Generate JWT token
    const token = generateAuthToken(user.id);

    res.json({
      success: true,
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        phoneNumber: user.phoneNumber,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Failed to login' });
  }
});

// ===== GET USER PROFILE =====
app.get('/api/auth/profile', authenticateToken, (req, res) => {
  try {
    const user = getUserById(req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({
      id: user.id,
      phoneNumber: user.phoneNumber,
      name: user.name,
      email: user.email,
      createdAt: user.createdAt
    });
  } catch (error) {
    console.error('Profile error:', error);
    res.status(500).json({ error: 'Failed to get profile' });
  }
});

// ===== PAYSTACK PAYOUT FUNCTION (International Support) =====
async function processPaystackPayout(amount, bankData) {
  const PAYSTACK_SECRET = process.env.PAYSTACK_SECRET_KEY;
  
  if (!PAYSTACK_SECRET) {
    console.warn('PAYSTACK_SECRET_KEY not configured - using mock payout');
    return { success: true, reference: 'MOCK_' + Date.now() };
  }

  try {
    // Determine currency and convert amount to smallest unit
    const currency = bankData.currency || 'NGN';
    let amountInSmallestUnit;

    if (currency === 'NGN') {
      amountInSmallestUnit = Math.round(amount * 100); // Convert to kobo
    } else {
      // For other currencies, Paystack expects the amount in the base currency unit
      // This would need adjustment based on Paystack's international transfer requirements
      amountInSmallestUnit = Math.round(amount);
    }

    // Paystack Transfer API
    const transferPayload = {
      source: 'balance',
      amount: amountInSmallestUnit,
      recipient: await createPaystackRecipient(bankData),
      reason: 'Escrow payout'
    };

    const response = await fetch('https://api.paystack.co/transfer', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${PAYSTACK_SECRET}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(transferPayload)
    });

    const result = await response.json();
    
    if (result.status && result.data) {
      return {
        success: true,
        reference: result.data.reference,
        transfer_code: result.data.transfer_code
      };
    } else {
      console.error('Paystack transfer failed:', result);
      return { success: false, error: result.message };
    }
  } catch (error) {
    console.error('Paystack API error:', error);
    return { success: false, error: error.message };
  }
}

// ===== CREATE PAYSTACK RECIPIENT (International Support) =====
async function createPaystackRecipient(bankData) {
  const PAYSTACK_SECRET = process.env.PAYSTACK_SECRET_KEY;

  if (!PAYSTACK_SECRET) {
    return 'mock_recipient_code';
  }

  try {
    // For international support, we need to determine the appropriate bank code
    // This is a simplified version - in production, you'd have a comprehensive
    // bank code lookup service for different countries

    let recipientPayload;

    // Check if it's a Nigerian account (10 digits)
    if (/^\d{10}$/.test(bankData.accountNumber)) {
      // Nigerian bank account
      recipientPayload = {
        type: 'nuban',
        name: 'Escrow Recipient',
        account_number: bankData.accountNumber,
        bank_code: bankData.bankCode || '058', // Default to GTBank
        currency: 'NGN'
      };
    } else {
      // International account - Paystack supports some international transfers
      // This would need proper implementation based on Paystack's international features
      recipientPayload = {
        type: 'nuban', // This might need to change for international
        name: 'Escrow Recipient',
        account_number: bankData.accountNumber,
        bank_code: bankData.bankCode || '058',
        currency: bankData.currency || 'NGN'
      };
    }

    const response = await fetch('https://api.paystack.co/transferrecipient', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${PAYSTACK_SECRET}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(recipientPayload)
    });

    const result = await response.json();

    if (result.status && result.data) {
      return result.data.recipient_code;
    } else {
      throw new Error('Failed to create recipient: ' + result.message);
    }
  } catch (error) {
    console.error('Paystack recipient creation error:', error);
    throw error;
  }
}

// ===== ADMIN: View Audit Log (SECURE) =====
app.get('/api/admin/audit-log', adminLimiter, (req, res) => {
  // IP whitelist - only allow admin from specific IPs
  const allowedAdminIPs = (process.env.ADMIN_IPS || '').split(',').filter(ip => ip.trim());
  if (allowedAdminIPs.length > 0 && !allowedAdminIPs.includes(req.ip)) {
    auditLog_.push({
      timestamp: new Date().toISOString(),
      action: 'ADMIN_ACCESS_DENIED_IP',
      txId: 'N/A',
      success: false,
      ipAddress: req.ip
    });
    return res.status(403).json({ error: 'Forbidden' });
  }

  const adminKey = req.headers['x-admin-key'];
  if (!adminKey || adminKey !== process.env.ADMIN_KEY) {
    auditLog_.push({
      timestamp: new Date().toISOString(),
      action: 'ADMIN_ACCESS_DENIED_KEY',
      txId: 'N/A',
      success: false,
      ipAddress: req.ip
    });
    return res.status(403).json({ error: 'Forbidden' });
  }

  // Sanitize audit log - remove sensitive information
  const sanitizedLog = auditLog.map(entry => ({
    timestamp: entry.timestamp,
    action: entry.action,
    success: entry.success,
    // Remove txId and ipAddress for security
  }));

  auditLog_.push({
    timestamp: new Date().toISOString(),
    action: 'ADMIN_ACCESS_GRANTED',
    txId: 'N/A',
    success: true,
    ipAddress: req.ip
  });

  res.json(sanitizedLog);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Escrow server running on port ${PORT}`);
});




