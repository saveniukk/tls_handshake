const net = require('net');
const crypto = require('crypto');
const { createChannel } = require('./protocol');
const { deriveKeys, encrypt, decrypt } = require('./secure');
const { chat } = require('./chat');
const fs = require('fs');
const certName = process.argv[2] || 'server';
const certificate = fs.readFileSync(`certs/${certName}.cert.pem`, 'utf8');
const privateKey = fs.readFileSync(`certs/${certName}.key.pem`, 'utf8');

const server = net.createServer(async (socket) => {
    socket.on('error', (err) => console.log('Помилка:', err.message));
    const channel = createChannel(socket);

    const clientHello = await channel.receive();
    console.log('1. Отримано client hello:', clientHello.random);

    const serverRandom = crypto.randomBytes(32).toString('hex');
    channel.send({ type: 'server_hello', random: serverRandom, certificate });
    console.log('2. Надіслано server hello:', serverRandom);

    const message = await channel.receive();
    const premaster = crypto.privateDecrypt(
        { key: privateKey, oaepHash: 'sha256' },
        Buffer.from(message.data, 'base64')
    );
    console.log('3. Розшифровано premaster:', premaster.toString('hex'));

    const { clientKey, serverKey } = deriveKeys(premaster, clientHello.random, serverRandom);
    console.log('4. Ключі:', clientKey.toString('hex'), serverKey.toString('hex'));

    const ready = await channel.receive();
    console.log('5. Клієнт каже:', decrypt(clientKey, ready));
    channel.send({ type: 'ready', ...encrypt(serverKey, 'готовий') });

    socket.on('close', () => process.exit());
    chat(channel, serverKey, clientKey, 'Клієнт');
});

server.listen(5000, () => console.log('Сервер запущено на порту 5000'));