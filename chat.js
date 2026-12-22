const readline = require('readline');
const { encrypt, decrypt } = require('./secure');

async function chat(channel, sendKey, receiveKey, peer) {
    const input = readline.createInterface({ input: process.stdin });
    console.log('--- Захищений чат ---');

    input.on('line', (text) => {
        const message = encrypt(sendKey, text);
        channel.send({ type: 'chat', ...message });
        console.log('   (по мережі пішло:', message.data, ')');
    });

    while (true) {
        const message = await channel.receive();
        console.log(`${peer}: ${decrypt(receiveKey, message)}`);
    }
}

module.exports = { chat };