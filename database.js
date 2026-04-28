const { Pool } = require('pg');
const crypto = require('crypto');

// Database connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  user: 'postgres',  // Explicitly set PostgreSQL user
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

// Initialize database tables
async function initializeDatabase() {
  try {
    // Users table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id VARCHAR(64) PRIMARY KEY,
        phone_number VARCHAR(20) UNIQUE NOT NULL,
        name VARCHAR(255) NOT NULL,
        email VARCHAR(255),
        pin_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);
    console.log('Users table created');

    // Transactions table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS transactions (
        id VARCHAR(64) PRIMARY KEY,
        amount DECIMAL(15,2) NOT NULL,
        status VARCHAR(20) DEFAULT 'ACTIVE',
        view_count INTEGER DEFAULT 0,
        expires_at BIGINT NOT NULL,
        created_at BIGINT DEFAULT EXTRACT(epoch FROM NOW()) * 1000,
        sender_email VARCHAR(255),
        payment_status VARCHAR(20) DEFAULT 'COMPLETED',
        expiry_hours DECIMAL(4,2) DEFAULT 2.0,
        pin_hash VARCHAR(255) NOT NULL,
        seal VARCHAR(128) NOT NULL,
        signature VARCHAR(128) NOT NULL,
        claimed_at BIGINT,
        claimed_by_ip VARCHAR(45),
        paystack_reference VARCHAR(255)
      )
    `);
    console.log('Transactions table created');

    // Failed attempts table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS failed_attempts (
        transaction_id VARCHAR(64) NOT NULL,
        ip_address VARCHAR(45) NOT NULL,
        attempt_count INTEGER DEFAULT 1,
        last_attempt TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (transaction_id, ip_address)
      )
    `);
    console.log('Failed attempts table created');

    // Audit log table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS audit_log (
        id SERIAL PRIMARY KEY,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        action VARCHAR(100) NOT NULL,
        transaction_id VARCHAR(64),
        success BOOLEAN NOT NULL,
        ip_address VARCHAR(45)
      )
    `);
    console.log('Audit log table created');

    console.log('Database initialized successfully');
  } catch (error) {
    console.error('Database initialization error:', error);
    // Don't exit in development, but log the error
    if (process.env.NODE_ENV === 'production') {
      process.exit(1);
    }
  }
}

// User management functions
async function saveUser(userId, userData) {
  try {
    console.log('Saving user:', userId, userData.phoneNumber);
    const result = await pool.query(
      'INSERT INTO users (id, phone_number, name, email, pin_hash) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO UPDATE SET phone_number = EXCLUDED.phone_number, name = EXCLUDED.name, email = EXCLUDED.email, pin_hash = EXCLUDED.pin_hash',
      [userId, userData.phoneNumber, userData.name, userData.email, userData.pinHash]
    );
    console.log('User saved successfully, row count:', result.rowCount);
  } catch (error) {
    console.error('Error saving user:', error);
    throw error;
  }
}

async function getUser(userId) {
  try {
    const result = await pool.query('SELECT * FROM users WHERE id = $1', [userId]);
    if (result.rows.length === 0) return null;

    const row = result.rows[0];
    return {
      id: row.id,
      phoneNumber: row.phone_number,
      name: row.name,
      email: row.email,
      pinHash: row.pin_hash,
      createdAt: row.created_at
    };
  } catch (error) {
    console.error('Error getting user:', error);
    return null;
  }
}

async function getUserByPhone(phoneNumber) {
  try {
    const result = await pool.query('SELECT * FROM users WHERE phone_number = $1', [phoneNumber]);
    if (result.rows.length === 0) return null;

    const row = result.rows[0];
    return {
      id: row.id,
      phoneNumber: row.phone_number,
      name: row.name,
      email: row.email,
      pinHash: row.pin_hash,
      createdAt: row.created_at
    };
  } catch (error) {
    console.error('Error getting user by phone:', error);
    return null;
  }
}

// Transaction management functions
async function saveTransaction(txId, txData) {
  try {
    await pool.query(`
      INSERT INTO transactions (id, amount, status, view_count, expires_at, created_at, sender_email, payment_status, expiry_hours, pin_hash, seal, signature, claimed_at, claimed_by_ip, paystack_reference)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
      ON CONFLICT (id) DO UPDATE SET
        status = EXCLUDED.status,
        view_count = EXCLUDED.view_count,
        claimed_at = EXCLUDED.claimed_at,
        claimed_by_ip = EXCLUDED.claimed_by_ip,
        paystack_reference = EXCLUDED.paystack_reference
    `, [
      txId,
      txData.amount,
      txData.status,
      txData.viewCount || 0,
      txData.expiresAt,
      txData.createdAt,
      txData.senderEmail,
      txData.paymentStatus,
      txData.expiryHours,
      txData.pinHash,
      txData.seal,
      txData.signature,
      txData.claimedAt,
      txData.claimedByIp,
      txData.paystackReference
    ]);
  } catch (error) {
    console.error('Error saving transaction:', error);
    throw error;
  }
}

async function getTransaction(txId) {
  try {
    const result = await pool.query('SELECT * FROM transactions WHERE id = $1', [txId]);
    if (result.rows.length === 0) return null;

    const row = result.rows[0];
    return {
      id: row.id,
      amount: parseFloat(row.amount),
      status: row.status,
      viewCount: row.view_count,
      failedAttempts: await getFailedAttempts(txId),
      expiresAt: parseInt(row.expires_at),
      createdAt: parseInt(row.created_at),
      senderEmail: row.sender_email,
      paymentStatus: row.payment_status,
      expiryHours: parseFloat(row.expiry_hours),
      pinHash: row.pin_hash,
      seal: row.seal,
      signature: row.signature,
      claimedAt: row.claimed_at ? parseInt(row.claimed_at) : undefined,
      claimedByIp: row.claimed_by_ip,
      paystackReference: row.paystack_reference
    };
  } catch (error) {
    console.error('Error getting transaction:', error);
    return null;
  }
}

async function getFailedAttempts(txId) {
  try {
    const result = await pool.query('SELECT ip_address, attempt_count FROM failed_attempts WHERE transaction_id = $1', [txId]);
    const attempts = {};
    result.rows.forEach(row => {
      attempts[row.ip_address] = row.attempt_count;
    });
    return attempts;
  } catch (error) {
    console.error('Error getting failed attempts:', error);
    return {};
  }
}

async function incrementFailedAttempts(txId, ipAddress) {
  try {
    await pool.query(`
      INSERT INTO failed_attempts (transaction_id, ip_address, attempt_count, last_attempt)
      VALUES ($1, $2, 1, CURRENT_TIMESTAMP)
      ON CONFLICT (transaction_id, ip_address) DO UPDATE SET
        attempt_count = failed_attempts.attempt_count + 1,
        last_attempt = CURRENT_TIMESTAMP
    `, [txId, ipAddress]);
  } catch (error) {
    console.error('Error incrementing failed attempts:', error);
  }
}

async function updateTransactionViewCount(txId, viewCount) {
  try {
    await pool.query('UPDATE transactions SET view_count = $1 WHERE id = $2', [viewCount, txId]);
  } catch (error) {
    console.error('Error updating view count:', error);
  }
}

// Audit logging
async function auditLog(action, txId, success, ipAddress) {
  try {
    await pool.query(
      'INSERT INTO audit_log (action, transaction_id, success, ip_address) VALUES ($1, $2, $3, $4)',
      [action, txId ? txId.substring(0, 8) + '...' : null, success, ipAddress]
    );

    // Keep only last 1000 entries
    await pool.query('DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY timestamp DESC LIMIT 1000)');
  } catch (error) {
    console.error('Error saving audit log:', error);
  }
}

async function getAuditLog() {
  try {
    const result = await pool.query('SELECT timestamp, action, success FROM audit_log ORDER BY timestamp DESC LIMIT 100');
    return result.rows.map(row => ({
      timestamp: row.timestamp.toISOString(),
      action: row.action,
      success: row.success
    }));
  } catch (error) {
    console.error('Error getting audit log:', error);
    return [];
  }
}

// Graceful shutdown
process.on('SIGINT', () => {
  pool.end(() => {
    console.log('Database pool closed');
    process.exit(0);
  });
});

module.exports = {
  initializeDatabase,
  saveUser,
  getUser,
  getUserByPhone,
  saveTransaction,
  getTransaction,
  incrementFailedAttempts,
  updateTransactionViewCount,
  auditLog,
  getAuditLog
};