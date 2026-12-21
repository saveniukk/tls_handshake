const net = require('net');
const crypto = require('crypto');
const { createChannel } = require('./protocol');

const socket = net.connect(5000, 'localhost', async () => {
    const channel = createChannel(socket);

    const clientRandom = crypto.randomBytes(32).toString('hex');
    channel.send({ type: 'client_hello', random: clientRandom });
    console.log('1. Надіслано client hello:', clientRandom);

    const serverHello = await channel.receive();
    console.log('2. Отримано server hello:', serverHello.random);

    socket.end();
});