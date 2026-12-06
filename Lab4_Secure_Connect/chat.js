require('dotenv').config();
const { io } = require('socket.io-client');
const url = `http://localhost:${process.env.PORT || 5000}`;
const password = '123456';
const sockets = [];

async function request(path, body) {
    const response = await fetch(url + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message);
    return data;
}

async function connect(username) {
    const email = `${username.toLowerCase()}.${Date.now()}@example.com`;
    await request('/api/auth/signup', { username, email, password });
    const { token } = await request('/api/auth/login', { email, password });
    const socket = io(url, { auth: { token }, reconnection: false });
    sockets.push(socket);
    socket.on('chatMessage', data => {
        console.log(`${username} received: [${data.room}] ${data.username}: ${data.message}`);
    });
    await new Promise((resolve, reject) => {
        socket.once('connect_error', reject);
        socket.once('joined', resolve);
        socket.once('connect', () => socket.emit('joinRoom', 'general'));
    });
    return socket;
}

function send(sender, receiver, message) {
    return new Promise(resolve => {
        receiver.once('chatMessage', resolve);
        sender.emit('chatMessage', message);
    });
}

async function demo() {
    const aditi = await connect('Aditi');
    const rohan = await connect('Rohan');
    await send(aditi, rohan, 'Hey team, backend is ready');
    await send(rohan, aditi, 'Testing chat now...');
    await send(aditi, rohan, 'Messages arriving in real time');
}

const timeout = setTimeout(() => {
    console.error('Chat demo timed out. Check that the server is running.');
    sockets.forEach(socket => socket.disconnect());
    process.exit(1);
}, 15000);
demo().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
}).finally(() => {
    clearTimeout(timeout);
    sockets.forEach(socket => socket.disconnect());
});