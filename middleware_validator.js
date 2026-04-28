const IntegrityChecker = require('./integrity_checker');
const OperationValidator = require('./operation_validator');

/**
 * Express Middleware for Operation & Code Validation
 * Validates every request with integrity and key checks
 */

class MiddlewareValidator {
  constructor() {
    this.integrityChecker = new IntegrityChecker();
    this.operationValidator = new OperationValidator();
  }

  /**
   * Middleware: Verify code integrity before processing requests
   */
  verifyCodeIntegrity() {
    return (req, res, next) => {
      const integrityCheck = this.integrityChecker.verifyCodeIntegrity('server.js');
      
      if (!integrityCheck.valid) {
        console.error('❌ CODE INTEGRITY VIOLATION:', integrityCheck.reason);
        return res.status(500).json({
          error: 'Server integrity check failed',
          details: integrityCheck.reason,
        });
      }

      req.integrityCheck = integrityCheck;
      next();
    };
  }

  /**
   * Middleware: Validate API key and operation
   */
  validateOperation(requiredPermissions = []) {
    return (req, res, next) => {
      const apiKey = req.headers['x-api-key'] || req.headers.authorization?.replace('Bearer ', '');
      const userId = req.body?.userId || req.user?.id;
      const operationName = req.body?.operation || req.path.toUpperCase();

      if (!apiKey) {
        return res.status(401).json({
          error: 'API key required',
          code: 'NO_API_KEY',
        });
      }

      // Validate operation
      const validation = this.operationValidator.validateOperation(
        operationName,
        apiKey,
        userId,
        req.body
      );

      if (!validation.valid) {
        console.warn('⚠ Operation rejected:', validation.reason);
        return res.status(403).json({
          error: 'Operation validation failed',
          reason: validation.reason,
          operationId: validation.operationId,
        });
      }

      // Check permissions
      const keyValidation = this.operationValidator.verifyApiKey(apiKey);
      const hasPermission = requiredPermissions.length === 0 || 
        requiredPermissions.some(p => keyValidation.permissions?.includes(p));

      if (!hasPermission) {
        console.warn('⚠ Insufficient permissions:', requiredPermissions);
        return res.status(403).json({
          error: 'Insufficient permissions',
          required: requiredPermissions,
          operationId: validation.operationId,
        });
      }

      // Attach validation info to request
      req.operationId = validation.operationId;
      req.operationSignature = validation.signature;
      req.operationTimestamp = validation.timestamp;
      req.keyId = keyValidation.keyId;

      next();
    };
  }

  /**
   * Middleware: Verify request signature
   */
  verifyRequestSignature() {
    return (req, res, next) => {
      const signature = req.headers['x-signature'];
      if (!signature) {
        return res.status(400).json({
          error: 'Request signature required',
          code: 'NO_SIGNATURE',
        });
      }

      const bodyString = JSON.stringify(req.body);
      const verification = this.operationValidator.verifyOperationSignature(
        req.body.operation,
        req.body.userId,
        req.body,
        parseInt(req.headers['x-timestamp']),
        signature
      );

      if (!verification.valid) {
        console.error('❌ Signature verification failed:', verification.reason);
        return res.status(401).json({
          error: 'Invalid request signature',
          reason: verification.reason,
        });
      }

      next();
    };
  }

  /**
   * Middleware: Log operation response
   */
  logOperation() {
    return (req, res, next) => {
      // Override res.json to log all responses
      const originalJson = res.json;
      res.json = function(data) {
        if (req.operationId) {
          this.operationValidator?.logOperation({
            operationId: req.operationId,
            operationName: req.body?.operation,
            userId: req.body?.userId,
            status: data.error ? 'FAILED' : 'SUCCESS',
            statusCode: this.statusCode,
            response: data,
            timestamp: new Date().toISOString(),
          });
        }
        return originalJson.call(this, data);
      }.bind({ operationValidator: this.operationValidator, ...res });

      next();
    };
  }

  /**
   * Helper: Create request with signature
   */
  createSignedRequest(operation, userId, data = {}) {
    const timestamp = Date.now();
    const requestData = {
      operation,
      userId,
      ...data,
    };

    const signature = this.operationValidator.createOperationSignature(
      operation,
      userId,
      data,
      timestamp
    );

    return {
      headers: {
        'x-api-key': process.env.ADMIN_KEY,
        'x-signature': signature,
        'x-timestamp': timestamp.toString(),
      },
      body: requestData,
    };
  }

  /**
   * Get validator instances
   */
  getValidators() {
    return {
      integrity: this.integrityChecker,
      operation: this.operationValidator,
    };
  }
}

module.exports = MiddlewareValidator;
