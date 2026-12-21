function createChannel(socket) {
    let buffer = '';
    const queue = [];
    let waiting = null;

    socket.setEncoding('utf8');
    socket.on('data', (chunk) => {
        buffer += chunk;
        let end;
        while ((end = buffer.indexOf('\n')) !== -1) {
            const message = JSON.parse(buffer.slice(0, end));
            buffer = buffer.slice(end + 1);
            if (waiting) {
                waiting(message);
                waiting = null;
            } else {
                queue.push(message);
            }
        }
    });

    return {
        send: (message) => socket.write(JSON.stringify(message) + '\n'),
        receive: () => queue.length
            ? Promise.resolve(queue.shift())
            : new Promise((resolve) => { waiting = resolve; })
    };
}

module.exports = { createChannel };