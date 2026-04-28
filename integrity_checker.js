const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/**
 * Code Integrity Checker
 * Prevents unauthorized modifications to code and ensures all operations are verified
 */

class IntegrityChecker {
  constructor(secretKey = process.env.INTEGRITY_SECRET) {
    this.secretKey = secretKey || 'default-integrity-secret';
    this.codeChecksums = new Map();
    this.initializeChecksums();
  }

  /**
   * Calculate checksum of a file or code block
   */
  calculateChecksum(content) {
    return crypto
      .createHmac('sha256', this.secretKey)
      .update(content)
      .digest('hex');
  }

  /**
   * Initialize checksums for all critical files
   */
  initializeChecksums() {
    const criticalFiles = [
      'server.js',
      'security.js',
      'database.js',
    ];

    criticalFiles.forEach(file => {
      try {
        const filePath = path.join(__dirname, file);
        if (fs.existsSync(filePath)) {
          const content = fs.readFileSync(filePath, 'utf8');
          const checksum = this.calculateChecksum(content);
          this.codeChecksums.set(file, checksum);
        }
      } catch (err) {
        console.error(`Failed to initialize checksum for ${file}:`, err);
      }
    });
  }

  /**
   * Verify code integrity - ensure file hasn't been tampered with
   */
  verifyCodeIntegrity(filename) {
    try {
      const filePath = path.join(__dirname, filename);
      if (!fs.existsSync(filePath)) {
        return { valid: false, reason: 'File not found' };
      }

      const content = fs.readFileSync(filePath, 'utf8');
      const currentChecksum = this.calculateChecksum(content);
      const storedChecksum = this.codeChecksums.get(filename);

      if (!storedChecksum) {
        return { valid: false, reason: 'No stored checksum for verification' };
      }

      const isValid = currentChecksum === storedChecksum;
      return {
        valid: isValid,
        reason: isValid ? 'OK' : 'Code has been modified',
        current: currentChecksum,
        expected: storedChecksum,
      };
    } catch (err) {
      return { valid: false, reason: err.message };
    }
  }

  /**
   * Create secure operation token with integrity hash
   */
  createOperationToken(operationData) {
    const operationString = JSON.stringify(operationData);
    const hash = crypto.createHmac('sha256', this.secretKey).update(operationString).digest('hex');
    
    return {
      operation: operationData,
      token: hash,
      timestamp: Date.now(),
      signature: this.signData(operationString),
    };
  }

  /**
   * Verify operation token hasn't been modified
   */
  verifyOperationToken(tokenObj) {
    if (!tokenObj || !tokenObj.operation || !tokenObj.token) {
      return { valid: false, reason: 'Invalid token structure' };
    }

    const operationString = JSON.stringify(tokenObj.operation);
    const expectedHash = crypto.createHmac('sha256', this.secretKey).update(operationString).digest('hex');
    
    const isValid = tokenObj.token === expectedHash;
    
    return {
      valid: isValid,
      reason: isValid ? 'Token verified' : 'Token signature mismatch',
      age: Date.now() - tokenObj.timestamp,
    };
  }

  /**
   * Sign data cryptographically
   */
  signData(data) {
    return crypto
      .createHmac('sha256', this.secretKey)
      .update(data)
      .digest('hex');
  }

  /**
   * Verify data signature
   */
  verifyDataSignature(data, signature) {
    const expectedSignature = this.signData(data);
    return expectedSignature === signature;
  }

  /**
   * Generate immutable audit record
   */
  createAuditRecord(action, details, userId) {
    const record = {
      action,
      details,
      userId,
      timestamp: new Date().toISOString(),
      codeState: Array.from(this.codeChecksums.entries()),
    };

    const recordString = JSON.stringify(record);
    record.integrity = this.signData(recordString);
    
    return record;
  }

  /**
   * Verify audit record hasn't been tampered with
   */
  verifyAuditRecord(record) {
    if (!record || !record.integrity) {
      return { valid: false, reason: 'Invalid audit record' };
    }

    const recordCopy = { ...record };
    const integrity = recordCopy.integrity;
    delete recordCopy.integrity;

    const recordString = JSON.stringify(recordCopy);
    const expectedIntegrity = this.signData(recordString);

    return {
      valid: integrity === expectedIntegrity,
      reason: integrity === expectedIntegrity ? 'Audit record verified' : 'Audit record tampering detected',
    };
  }
}

module.exports = IntegrityChecker;
