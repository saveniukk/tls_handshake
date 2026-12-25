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
const queues = new Map();
const incoming = new Map();

const MAX_PACKET = 256;
const CHUNK = 96;
const DELAY = 30;

function linkTo(neighbor) {
    if (!links.has(neighbor)) {
        const socket = net.connect(topology[neighbor].port, 'localhost');
        socket.on('error', () => console.log(`Вузол ${neighbor} не запущений`));
        socket.on('close', () => links.delete(neighbor));
        links.set(neighbor, createChannel(socket));
    }
    return links.get(neighbor);
}

function nextHop(target) {
    const queue = me.neighbors.map((neighbor) => [neighbor, neighbor]);
    const visited = new Set([name, ...me.neighbors]);
    while (queue.length > 0) {
        const [node, first] = queue.shift();
        if (node === target) return first;
        for (const next of topology[node].neighbors) {
            if (!visited.has(next)) {
                visited.add(next);
                queue.push([next, first]);
            }
        }
    }
    return null;
}

function sendPacket(neighbor, packet) {
    const size = Buffer.byteLength(JSON.stringify(packet) + '\n');
    if (size > MAX_PACKET) throw new Error(`Пакет завеликий: ${size} байт`);

    const previous = queues.get(neighbor) || Promise.resolve();
    queues.set(neighbor, previous.then(() => {
        linkTo(neighbor).send(packet);
        return new Promise((resolve) => setTimeout(resolve, DELAY));
    }));
}

function send(to, body) {
    const hop = nextHop(to);
    if (!hop) {
        console.log(`Немає маршруту до ${to}`);
        return;
    }

    const bytes = Buffer.from(JSON.stringify(body));
    const total = Math.ceil(bytes.length / CHUNK);
    const id = crypto.randomBytes(4).toString('hex');
    console.log(`  -> ${to}: ${body.type}, ${bytes.length} байт, пакетів: ${total}`);

    for (let index = 0; index < total; index++) {
        const data = bytes.subarray(index * CHUNK, (index + 1) * CHUNK).toString('base64');
        sendPacket(hop, { from: name, to, id, index, total, data });
    }
}

function collect({ from, id, index, total, data }) {
    const key = `${from}:${id}`;
    const parts = incoming.get(key) || new Map();
    parts.set(index, Buffer.from(data, 'base64'));
    incoming.set(key, parts);
    if (parts.size < total) return null;

    incoming.delete(key);
    const ordered = Array.from({ length: total }, (_, i) => parts.get(i));
    return JSON.parse(Buffer.concat(ordered).toString('utf8'));
}

function connect(target) {
    const existing = sessions.get(target);
    if (existing?.ready) return Promise.resolve();
    if (existing?.whenReady) return existing.whenReady;

    const clientRandom = crypto.randomBytes(32).toString('hex');
    const session = { isClient: true, clientRandom };
    session.whenReady = new Promise((resolve) => { session.onReady = resolve; });
    sessions.set(target, session);
    send(target, { type: 'client_hello', random: clientRandom });
    return session.whenReady;
}

function broadcast(text) {
    for (const target of Object.keys(topology)) {
        if (target === name) continue;
        connect(target).then(() => {
            const { sendKey } = sessions.get(target);
            send(target, { type: 'chat', broadcast: true, ...encrypt(sendKey, text) });
        });
    }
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
        session.onReady?.();
        if (!session.isClient) {
            send(from, { type: 'ready', ...encrypt(session.sendKey, 'готовий') });
        }
        console.log(`--- Захищений канал з ${from} встановлено ---`);
    },

    chat(from, message) {
        const mark = message.broadcast ? ' (всім)' : '';
        console.log(`${from}${mark}: ${decrypt(sessions.get(from).receiveKey, message)}`);
    }
};

net.createServer(async (socket) => {
    socket.on('error', () => {});
    const channel = createChannel(socket);
    while (true) {
        const packet = await channel.receive();
        if (packet.to !== name) {
            const hop = nextHop(packet.to);
            if (packet.index === 0) console.log(`Пересилаю ${packet.from} -> ${packet.to} через ${hop}`);
            sendPacket(hop, packet);
            continue;
        }
        const body = collect(packet);
        if (!body) continue;
        const { from } = packet;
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

    if (command === 'connect' && topology[target] && target !== name) {
        sessions.delete(target);
        connect(target);
    } else if (command === 'broadcast' && target) {
        broadcast([target, ...words].join(' '));
    } else if (command === 'send') {
        const session = sessions.get(target);
        if (!session || !session.ready) {
            console.log(`Спочатку: connect ${target}`);
            return;
        }
        send(target, { type: 'chat', ...encrypt(session.sendKey, words.join(' ')) });
    } else {
        console.log('Команди: connect B | send B текст | broadcast текст');
    }
});