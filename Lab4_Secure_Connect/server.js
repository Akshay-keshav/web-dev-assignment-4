require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { MongoClient, ObjectId } = require('mongodb');
const { Server } = require('socket.io');
const { createServer } = require('node:http');
const { EventEmitter } = require('node:events');

const app = express();
const server = createServer(app);
const io = new Server(server);
const events = new EventEmitter();
const PORT = process.env.PORT || 5000;
const SECRET = process.env.JWT_SECRET;
let users, notes;

app.use(express.json());

events.on('signup', username => console.log('User registered:', username));
events.on('login', username => console.log('User logged in:', username));
events.on('note', (action, username) => console.log(`Note ${action} by ${username}`));
events.on('chat', (room, username, message) => console.log(`[${room}] ${username}: ${message}`));

function getToken(headers) {
    const auth = headers.authorization || '';
    if (auth.startsWith('Bearer ')) return auth.slice(7);
    const cookie = (headers.cookie || '').split(';').map(c => c.trim());
    return cookie.find(c => c.startsWith('token='))?.slice(6);
}

function authenticate(req, res, next) {
    const token = getToken(req.headers);
    if (!token) return res.status(403).json({ message: 'No token provided' });
    try {
        req.user = jwt.verify(token, SECRET, { algorithms: ['HS256'] });
        next();
    } catch {
        res.status(401).json({ message: 'Invalid or expired token' });
    }
}

function adminOnly(req, res, next) {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Admin access required' });
    }
    next();
}

function isText(value) {
    return typeof value === 'string' && value.trim().length > 0;
}

app.post('/api/auth/signup', async (req, res) => {
    const { username, email, password } = req.body || {};
    if (!isText(username) || !isText(email) || !email.includes('@') ||
        typeof password !== 'string' || password.length < 6 || Buffer.byteLength(password) > 72) {
        return res.status(400).json({ message: 'Valid username, email and password (6+ characters, max 72 bytes) required' });
    }
    const user = {
        username: username.trim(),
        email: email.trim().toLowerCase(),
        password: await bcrypt.hash(password, 10),
        role: 'user'
    };
    try {
        const result = await users.insertOne(user);
        events.emit('signup', user.username);
        res.status(201).json({ message: 'User registered', id: result.insertedId, username: user.username, email: user.email });
    } catch (error) {
        if (error.code === 11000) return res.status(409).json({ message: 'Email already registered' });
        throw error;
    }
});

app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body || {};
    if (!isText(email) || typeof password !== 'string' || Buffer.byteLength(password) > 72) {
        return res.status(400).json({ message: 'Valid email and password required' });
    }
    const user = await users.findOne({ email: email.trim().toLowerCase() });
    if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({ message: 'Invalid email or password' });
    }
    const token = jwt.sign({ id: user._id.toString(), username: user.username, role: user.role }, SECRET, { expiresIn: '1h' });
    res.cookie('token', token, { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 3600000 });
    events.emit('login', user.username);
    res.json({ message: 'Login successful', token, role: user.role });
});

app.get('/api/profile', authenticate, (req, res) => {
    res.json({ id: req.user.id, username: req.user.username, role: req.user.role });
});
app.get('/api/admin', authenticate, adminOnly, (req, res) => {
    res.json({ message: 'Welcome Admin' });
});

app.post('/api/notes', authenticate, async (req, res) => {
    const { title, content } = req.body || {};
    if (!isText(title) || !isText(content)) {
        return res.status(400).json({ message: 'Title and content required' });
    }
    const note = { title: title.trim(), content: content.trim(), owner: req.user.id, createdAt: new Date(), updatedAt: new Date() };
    const result = await notes.insertOne(note);
    events.emit('note', 'created', req.user.username);
    res.status(201).json({ _id: result.insertedId, ...note });
});

app.get('/api/notes', authenticate, async (req, res) => {
    res.json(await notes.find({ owner: req.user.id }).toArray());
});

function noteFilter(req) {
    if (!/^[a-fA-F0-9]{24}$/.test(req.params.id)) return null;
    return { _id: new ObjectId(req.params.id), owner: req.user.id };
}

app.get('/api/notes/:id', authenticate, async (req, res) => {
    const filter = noteFilter(req);
    if (!filter) return res.status(400).json({ message: 'Invalid note ID' });
    const note = await notes.findOne(filter);
    if (!note) return res.status(404).json({ message: 'Note not found' });
    res.json(note);
});

app.put('/api/notes/:id', authenticate, async (req, res) => {
    const filter = noteFilter(req);
    if (!filter) return res.status(400).json({ message: 'Invalid note ID' });
    const { title, content } = req.body || {};
    if (!isText(title) || !isText(content)) {
        return res.status(400).json({ message: 'Title and content required' });
    }
    const note = await notes.findOneAndUpdate(filter, {
        $set: { title: title.trim(), content: content.trim(), updatedAt: new Date() }
    }, { returnDocument: 'after' });
    if (!note) return res.status(404).json({ message: 'Note not found' });
    events.emit('note', 'updated', req.user.username);
    res.json(note);
});

app.delete('/api/notes/:id', authenticate, async (req, res) => {
    const filter = noteFilter(req);
    if (!filter) return res.status(400).json({ message: 'Invalid note ID' });
    const result = await notes.deleteOne(filter);
    if (!result.deletedCount) return res.status(404).json({ message: 'Note not found' });
    events.emit('note', 'deleted', req.user.username);
    res.json({ message: 'Note deleted' });
});

io.use((socket, next) => {
    try {
        const token = socket.handshake.auth.token || getToken(socket.handshake.headers);
        socket.user = jwt.verify(token, SECRET, { algorithms: ['HS256'] });
        next();
    } catch {
        next(new Error('Invalid or missing token'));
    }
});

io.on('connection', socket => {
    console.log('User connected:', socket.id);
    const expiry = setTimeout(() => socket.disconnect(true), Math.max(0, socket.user.exp * 1000 - Date.now()));
    socket.on('joinRoom', room => {
        if (typeof room !== 'string' || !/^[\w-]{1,40}$/.test(room)) return;
        if (socket.room) socket.leave('room:' + socket.room);
        socket.join('room:' + room);
        socket.room = room;
        console.log(`${socket.id} joined room ${room}`);
        socket.emit('joined', room);
    });
    socket.on('chatMessage', message => {
        if (!socket.room || !isText(message) || message.length > 1000) return;
        const data = { room: socket.room, username: socket.user.username, message: message.trim() };
        io.to('room:' + socket.room).emit('chatMessage', data);
        events.emit('chat', data.room, data.username, data.message);
    });
    socket.on('disconnect', () => {
        clearTimeout(expiry);
        console.log('User disconnected:', socket.id);
    });
});

app.use((req, res) => res.status(404).json({ message: 'Route not found' }));
app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ message: 'Invalid JSON' });
    console.error(err.message);
    res.status(500).json({ message: 'Server error' });
});

async function start() {
    if (!SECRET || SECRET === 'GENERATE_SECRET' || SECRET.length < 32) {
        throw new Error('Set a secure JWT_SECRET of at least 32 characters in .env');
    }
    const client = new MongoClient(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017', { serverSelectionTimeoutMS: 5000 });
    await client.connect();
    const db = client.db(process.env.DB_NAME || 'secure_connect');
    users = db.collection('users');
    notes = db.collection('notes');
    await users.createIndex({ email: 1 }, { unique: true });
    await notes.createIndex({ owner: 1 });
    const email = process.env.ADMIN_EMAIL;
    const password = process.env.ADMIN_PASSWORD;
    if (email || password) {
        if (!isText(email) || !email.includes('@') || !password || password.length < 8 || Buffer.byteLength(password) > 72) {
            throw new Error('Set both ADMIN_EMAIL and ADMIN_PASSWORD (8+ characters, max 72 bytes)');
        }
        const normalizedEmail = email.trim().toLowerCase();
        const existing = await users.findOne({ email: normalizedEmail });
        if (!existing) {
            await users.insertOne({ username: 'Admin', email: normalizedEmail, password: await bcrypt.hash(password, 10), role: 'admin' });
            console.log('Admin account created');
        } else if (existing.role !== 'admin') {
            console.log('Admin email already belongs to a regular user. Choose a different email.');
        }
    }
    console.log('MongoDB connected');
    server.listen(PORT, () => console.log(`[server] listening on http://localhost:${PORT}`));
}
start().catch(error => {
    console.error('Startup failed:', error.message);
    process.exit(1);
});