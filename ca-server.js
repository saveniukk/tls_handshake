const net = require('net');
const fs = require('fs');
const { X509Certificate } = require('crypto');
const { createChannel } = require('./protocol');

const root = new X509Certificate(fs.readFileSync('certs/ca.cert.pem'));

net.createServer(async (socket) => {
    socket.on('error', (err) => console.log('Помилка:', err.message));
    const channel = createChannel(socket);
    const request = await channel.receive();

    const cert = new X509Certificate(request.certificate);
    const now = new Date();
    const valid = cert.verify(root.publicKey)
        && now >= new Date(cert.validFrom)
        && now <= new Date(cert.validTo);

    console.log(`Перевірка ${cert.subject}: ${valid ? 'ДІЙСНИЙ' : 'ПІДРОБКА'}`);
    channel.send({ valid, subject: cert.subject });
}).listen(4000, () => console.log('Сервер перевірки (CA) на порту 4000'));