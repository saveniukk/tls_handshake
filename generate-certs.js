const forge = require('node-forge');
const crypto = require('crypto');
const fs = require('fs');
const topology = require('./topology');

function createCert(name, publicKey, issuerName, signingKey, isCA) {
    const cert = forge.pki.createCertificate();
    cert.publicKey = publicKey;
    cert.serialNumber = '01' + crypto.randomBytes(8).toString('hex');
    cert.validity.notBefore = new Date();
    cert.validity.notAfter = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);
    cert.setSubject([{ name: 'commonName', value: name }]);
    cert.setIssuer([{ name: 'commonName', value: issuerName }]);
    cert.setExtensions([{ name: 'basicConstraints', cA: isCA }]);
    cert.sign(signingKey, forge.md.sha256.create());
    return cert;
}

function save(file, cert, keys) {
    fs.writeFileSync(`certs/${file}.cert.pem`, forge.pki.certificateToPem(cert));
    fs.writeFileSync(`certs/${file}.key.pem`, forge.pki.privateKeyToPem(keys.privateKey));
}

fs.mkdirSync('certs', { recursive: true });
const newKeys = () => forge.pki.rsa.generateKeyPair(2048);

const caKeys = newKeys();
save('ca', createCert('Root CA', caKeys.publicKey, 'Root CA', caKeys.privateKey, true), caKeys);

for (const name of ['server', ...Object.keys(topology)]) {
    const keys = newKeys();
    save(name, createCert(name, keys.publicKey, 'Root CA', caKeys.privateKey, false), keys);
}

const evilKeys = newKeys();
save('fake', createCert('server', evilKeys.publicKey, 'Root CA', evilKeys.privateKey, false), evilKeys);

console.log('Сертифікати створено в папці certs');