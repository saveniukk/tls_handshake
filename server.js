const net = require('net');
const crypto = require('crypto');
const { createChannel } = require('./protocol');

const server = net.createServer(async (socket) => {
    socket.on('error', (err) => console.log('Помилка:', err.message));
    const channel = createChannel(socket);

    const clientHello = await channel.receive();
    console.log('1. Отримано client hello:', clientHello.random);

    const serverRandom = crypto.randomBytes(32).toString('hex');
    channel.send({ type: 'server_hello', random: serverRandom });
    console.log('2. Надіслано server hello:', serverRandom);
});

server.listen(5000, () => console.log('Сервер запущено на порту 5000'));