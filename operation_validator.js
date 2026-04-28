const crypto = require('crypto');

/**
 * Operation Validator
 * Validates every operation with key checks and integrity verification
 */

class OperationValidator {
  constructor(adminKeys = {}) {
    this.adminKeys = adminKeys;
    this.operationLogs = [];
    this.allowedOperations = new Set([
      'CREATE_USER',
      'LOGIN',
      'CREATE_TRANSACTION',
      'UPDATE_TRANSACTION',
      'VIEW_TRANSACTION',
      'PROCESS_PAYMENT',
      'CANCEL_TRANSACTION',
    ]);
  }

  /**
   * Validate operation before execution
   * Returns: { valid: boolean, reason: string, operationId: string }
   */
  validateOperation(operationName, apiKey, userId, operationData = {}) {
    const operationId = crypto.randomUUID();
    const timestamp = Date.now();

    // 1. Check operation is allowed
    if (!this.allowedOperations.has(operationName)) {
      return {
        valid: false,
        reason: `Operation not allowed: ${operationName}`,
        operationId,
      };
    }

    // 2. Verify API key
    const keyValidation = this.verifyApiKey(apiKey);
    if (!keyValidation.valid) {
      return {
        valid: false,
        reason: `API Key validation failed: ${keyValidation.reason}`,
        operationId,
      };
    }

    // 3. Verify user context
    if (!userId || typeof userId !== 'string') {
      return {
        valid: false,
        reason: 'Invalid user context',
        operationId,
      };
    }

    // 4. Create operation signature
    const operationSignature = this.createOperationSignature(
      operationName,
      userId,
      operationData,
      timestamp
    );

    // 5. Log validated operation
    this.logOperation({
      operationId,
      operationName,
      userId,
      keyId: keyValidation.keyId,
      timestamp,
      signature: operationSignature,
      status: 'VALIDATED',
    });

    return {
      valid: true,
      reason: 'Operation validated',
      operationId,
      signature: operationSignature,
      timestamp,
    };
  }

  /**
   * Verify API key is valid and authorized
   */
  verifyApiKey(apiKey) {
    if (!apiKey) {
      return { valid: false, reason: 'No API key provided' };
    }

    // Check against stored keys
    for (const [keyId, keyData] of Object.entries(this.adminKeys)) {
      if (keyData.key === apiKey && !keyData.revoked) {
        // Check if key has expired
        if (keyData.expiresAt && new Date(keyData.expiresAt) < new Date()) {
          return { valid: false, reason: 'API key expired', keyId };
        }

        return {
          valid: true,
          reason: 'API key verified',
          keyId,
          permissions: keyData.permissions || [],
        };
      }
    }

    return { valid: false, reason: 'Invalid or revoked API key' };
  }

  /**
   * Create unforgeable operation signature
   */
  createOperationSignature(operationName, userId, operationData, timestamp) {
    const signatureData = JSON.stringify({
      operation: operationName,
      user: userId,
      data: operationData,
      time: timestamp,
    });

    return crypto
      .createHmac('sha256', process.env.SIGNATURE_SECRET || 'default-signature-secret')
      .update(signatureData)
      .digest('hex');
  }

  /**
   * Verify operation hasn't been tampered with
   */
  verifyOperationSignature(operationName, userId, operationData, timestamp, signature) {
    const expectedSignature = this.createOperationSignature(
      operationName,
      userId,
      operationData,
      timestamp
    );

    return {
      valid: signature === expectedSignature,
      reason: signature === expectedSignature ? 'Signature verified' : 'Signature mismatch',
    };
  }

  /**
   * Log all operations for audit trail
   */
  logOperation(operationData) {
    const auditEntry = {
      ...operationData,
      logged: new Date().toISOString(),
    };

    // Add integrity hash
    auditEntry.hash = crypto
      .createHmac('sha256', process.env.JWT_SECRET || 'default-jwt-secret')
      .update(JSON.stringify(auditEntry))
      .digest('hex');

    this.operationLogs.push(auditEntry);

    // Keep only last 10000 operations in memory
    if (this.operationLogs.length > 10000) {
      this.operationLogs.shift();
    }

    return auditEntry;
  }

  /**
   * Check operation history hasn't been tampered with
   */
  verifyOperationLog(logEntry) {
    if (!logEntry || !logEntry.hash) {
      return { valid: false, reason: 'Invalid log entry' };
    }

    const logCopy = { ...logEntry };
    const expectedHash = logCopy.hash;
    delete logCopy.hash;

    const actualHash = crypto
      .createHmac('sha256', process.env.JWT_SECRET || 'default-jwt-secret')
      .update(JSON.stringify(logCopy))
      .digest('hex');

    return {
      valid: actualHash === expectedHash,
      reason: actualHash === expectedHash ? 'Log entry verified' : 'Log tampering detected',
    };
  }

  /**
   * Get audit trail for user
   */
  getUserAuditTrail(userId) {
    return this.operationLogs
      .filter(log => log.userId === userId)
      .map(log => ({
        ...log,
        verified: this.verifyOperationLog(log),
      }));
  }

  /**
   * Revoke an API key
   */
  revokeApiKey(keyId) {
    if (this.adminKeys[keyId]) {
      this.adminKeys[keyId].revoked = true;
      this.adminKeys[keyId].revokedAt = new Date().toISOString();
      return { success: true, message: 'API key revoked' };
    }
    return { success: false, message: 'Key not found' };
  }

  /**
   * Create new API key with permissions
   */
  createApiKey(permissions = []) {
    const keyId = crypto.randomUUID();
    const key = crypto.randomBytes(32).toString('hex');

    this.adminKeys[keyId] = {
      key,
      keyId,
      permissions,
      createdAt: new Date().toISOString(),
      revoked: false,
    };

    return { keyId, key, permissions };
  }

  /**
   * Get operation count for user
   */
  getOperationCount(userId, operationName = null) {
    let logs = this.operationLogs.filter(log => log.userId === userId);
    if (operationName) {
      logs = logs.filter(log => log.operationName === operationName);
    }
    return logs.length;
  }
}

module.exports = OperationValidator;
