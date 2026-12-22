const crypto = require('crypto');

function deriveKeys(premaster, clientRandom, serverRandom) {
    const salt = Buffer.from(clientRandom + serverRandom, 'hex');
    const material = Buffer.from(crypto.hkdfSync('sha256', premaster, salt, 'session keys', 64));
    return { clientKey: material.subarray(0, 32), serverKey: material.subarray(32) };
}

function encrypt(key, text) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return {
        iv: iv.toString('base64'),
        data: data.toString('base64'),
        tag: cipher.getAuthTag().toString('base64')
    };
}

function decrypt(key, message) {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(message.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(message.tag, 'base64'));
    return Buffer.concat([
        decipher.update(Buffer.from(message.data, 'base64')),
        decipher.final()
    ]).toString('utf8');
}

module.exports = { deriveKeys, encrypt, decrypt };