const net = require('net');
const crypto = require('crypto');
const { createChannel } = require('./protocol');
const { deriveKeys, encrypt, decrypt } = require('./secure');
const { chat } = require('./chat');
const { askCA } = require('./ca-client');

const socket = net.connect(5000, 'localhost', async () => {
    const channel = createChannel(socket);

    const clientRandom = crypto.randomBytes(32).toString('hex');
    channel.send({ type: 'client_hello', random: clientRandom });
    console.log('1. Надіслано client hello:', clientRandom);

    const serverHello = await channel.receive();
    console.log('2. Отримано server hello:', serverHello.random);

    const answer = await askCA(serverHello.certificate);
    if (!answer.valid || answer.subject !== 'CN=server') {
        console.log('Сертифікат НЕ пройшов перевірку, з\'єднання розірвано');
        socket.destroy();
        return;
    }
    console.log('Сертифікат перевірено:', answer.subject);

    const premaster = crypto.randomBytes(48);
    const encrypted = crypto.publicEncrypt(
        { key: new crypto.X509Certificate(serverHello.certificate).publicKey, oaepHash: 'sha256' },
        premaster
    ).toString('base64');

    channel.send({ type: 'premaster', data: encrypted });
    console.log('3. Premaster:', premaster.toString('hex'));
    console.log('   По мережі пішло:', encrypted);

    const { clientKey, serverKey } = deriveKeys(premaster, clientRandom, serverHello.random);
    console.log('4. Ключі:', clientKey.toString('hex'), serverKey.toString('hex'));

    channel.send({ type: 'ready', ...encrypt(clientKey, 'готовий') });
    const ready = await channel.receive();
    console.log('5. Сервер каже:', decrypt(serverKey, ready));

    socket.on('close', () => process.exit());
    chat(channel, clientKey, serverKey, 'Сервер');
});