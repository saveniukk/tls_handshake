const net = require('net');
const fs = require('fs');
const crypto = require('crypto');
const readline = require('readline');
const { createChannel } = require('./protocol');
const { deriveKeys, encrypt, decrypt } = require('./secure');
const { askCA } = require('./ca-client');
const topology = require('./topology');

const name = process.argv[2];
const me = topology[name];
if (!me) {
    console.log('Не вказано, який вузол запустити.');
    console.log('Напишіть назву вузла після node.js: A, B, C, D або E.');
    console.log('Наприклад: node node.js A');
    process.exit(1);
}

const certificate = fs.readFileSync(`certs/${name}.cert.pem`, 'utf8');
const privateKey = fs.readFileSync(`certs/${name}.key.pem`, 'utf8');

const sessions = new Map();
const links = new Map();

function linkTo(neighbor) {
    if (!links.has(neighbor)) {
        const socket = net.connect(topology[neighbor].port, 'localhost');
        socket.on('error', () => console.log(`Вузол ${neighbor} не запущений`));
        socket.on('close', () => links.delete(neighbor));
        links.set(neighbor, createChannel(socket));
    }
    return links.get(neighbor);
}

function send(to, body) {
    if (!me.neighbors.includes(to)) {
        console.log(`${to} не є сусідом`);
        return;
    }
    linkTo(to).send({ from: name, to, body });
}

const handlers = {
    client_hello(from, message) {
        const serverRandom = crypto.randomBytes(32).toString('hex');
        sessions.set(from, { clientRandom: message.random, serverRandom });
        console.log(`${from} хоче встановити канал, надсилаю сертифікат`);
        send(from, { type: 'server_hello', random: serverRandom, certificate });
    },

    async server_hello(from, message) {
        const session = sessions.get(from);
        const answer = await askCA(message.certificate);
        if (!answer.valid || answer.subject !== `CN=${from}`) {
            console.log(`Сертифікат ${from} НЕ пройшов перевірку`);
            sessions.delete(from);
            return;
        }
        console.log(`Сертифікат ${from} перевірено`);

        const premaster = crypto.randomBytes(48);
        const peerKey = new crypto.X509Certificate(message.certificate).publicKey;
        const encrypted = crypto.publicEncrypt({ key: peerKey, oaepHash: 'sha256' }, premaster);
        send(from, { type: 'premaster', data: encrypted.toString('base64') });

        const { clientKey, serverKey } = deriveKeys(premaster, session.clientRandom, message.random);
        session.sendKey = clientKey;
        session.receiveKey = serverKey;
        send(from, { type: 'ready', ...encrypt(session.sendKey, 'готовий') });
    },

    premaster(from, message) {
        const session = sessions.get(from);
        const premaster = crypto.privateDecrypt(
            { key: privateKey, oaepHash: 'sha256' },
            Buffer.from(message.data, 'base64')
        );
        const { clientKey, serverKey } = deriveKeys(premaster, session.clientRandom, session.serverRandom);
        session.sendKey = serverKey;
        session.receiveKey = clientKey;
    },

    ready(from, message) {
        const session = sessions.get(from);
        console.log(`${from}: ${decrypt(session.receiveKey, message)}`);
        session.ready = true;
        if (!session.isClient) {
            send(from, { type: 'ready', ...encrypt(session.sendKey, 'готовий') });
        }
        console.log(`--- Захищений канал з ${from} встановлено ---`);
    },

    chat(from, message) {
        console.log(`${from}: ${decrypt(sessions.get(from).receiveKey, message)}`);
    }
};

net.createServer(async (socket) => {
    socket.on('error', () => {});
    const channel = createChannel(socket);
    while (true) {
        const { from, body } = await channel.receive();
        try {
            await handlers[body.type](from, body);
        } catch (err) {
            console.log(`Помилка обробки від ${from}:`, err.message);
        }
    }
}).listen(me.port, () => {
    console.log(`Вузол ${name} на порту ${me.port}. Сусіди: ${me.neighbors.join(', ')}`);
    console.log('Команди: connect {node} | send {node} text');
});

readline.createInterface({ input: process.stdin }).on('line', (line) => {
    const [command, target, ...words] = line.trim().split(' ');

    if (command === 'connect' && topology[target]) {
        const clientRandom = crypto.randomBytes(32).toString('hex');
        sessions.set(target, { isClient: true, clientRandom });
        send(target, { type: 'client_hello', random: clientRandom });
    } else if (command === 'send') {
        const session = sessions.get(target);
        if (!session || !session.ready) {
            console.log(`Спочатку: connect ${target}`);
            return;
        }
        send(target, { type: 'chat', ...encrypt(session.sendKey, words.join(' ')) });
    } else {
        console.log('Команди: connect B | send B текст');
    }
});