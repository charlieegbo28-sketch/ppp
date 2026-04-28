// Generate secure secrets for production
const crypto = require('crypto');

console.log('=== MoneySMS Production Secrets Generator ===\n');

console.log('SYSTEM_INTEGRITY_SECRET=' + crypto.randomBytes(32).toString('hex'));
console.log('SIGNATURE_SECRET=' + crypto.randomBytes(32).toString('hex'));
console.log('JWT_SECRET=' + crypto.randomBytes(32).toString('hex'));
console.log('ADMIN_KEY=' + crypto.randomBytes(16).toString('hex'));

console.log('\n=== Copy these to your .env file ===');