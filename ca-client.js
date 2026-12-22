const net = require('net');
const { createChannel } = require('./protocol');

function askCA(certificate) {
    return new Promise((resolve) => {
        const socket = net.connect(4000, 'localhost', async () => {
            const channel = createChannel(socket);
            channel.send({ type: 'verify', certificate });
            const answer = await channel.receive();
            socket.end();
            resolve(answer);
        });
    });
}

module.exports = { askCA };