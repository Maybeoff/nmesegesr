const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');
const natUpnp = require('nat-upnp');
const baseX = require('base-x').default;
const readline = require('readline');
const os = require('os');
const https = require('https');

// Base58 alphabet (без 0, O, I, l)
const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const base58 = baseX(BASE58);

// Глобальные переменные
let client = null;
let externalIP = null;
let p2pPort = null;
let wss = null;
let connections = new Map(); // Map<peerId, {ws, sharedSecret, ping, lastPingTime}>

// Получение внешнего IP через HTTP запрос
function getExternalIP() {
    return new Promise((resolve, reject) => {
        https.get('https://api.2ip.io', (res) => {
            let data = '';
            res.on('data', (chunk) => data += chunk);
            res.on('end', () => {
                try {
                    const json = JSON.parse(data);
                    if (json.ip && /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(json.ip)) {
                        resolve(json.ip);
                    } else {
                        reject(new Error('Неверный формат IP в ответе'));
                    }
                } catch (err) {
                    reject(new Error('Ошибка парсинга JSON: ' + err.message));
                }
            });
        }).on('error', reject);
    });
}

// Получение локального IP
function getLocalIP() {
    const interfaces = os.networkInterfaces();
    for (const name of Object.keys(interfaces)) {
        for (const iface of interfaces[name]) {
            if (iface.family === 'IPv4' && !iface.internal) {
                return iface.address;
            }
        }
    }
    return '127.0.0.1';
}

// Упаковка IP и порта в 6-байтовый буфер
function packAddress(ip, port) {
    const buffer = Buffer.allocUnsafe(6);
    const parts = ip.split('.').map(Number);
    buffer[0] = parts[0];
    buffer[1] = parts[1];
    buffer[2] = parts[2];
    buffer[3] = parts[3];
    buffer.writeUInt16BE(port, 4);
    return buffer;
}

// Распаковка буфера в IP и порт
function unpackAddress(buffer) {
    const ip = `${buffer[0]}.${buffer[1]}.${buffer[2]}.${buffer[3]}`;
    const port = buffer.readUInt16BE(4);
    return { ip, port };
}

// Кодирование в Base58
function encodeAddress(ip, port) {
    const buffer = packAddress(ip, port);
    return base58.encode(buffer);
}

// Декодирование из Base58
function decodeAddress(encoded) {
    const buffer = Buffer.from(base58.decode(encoded));
    return unpackAddress(buffer);
}

// Генерация Diffie-Hellman ключей
function generateDH() {
    const dh = crypto.createDiffieHellman(2048);
    dh.generateKeys();
    return dh;
}

// Шифрование сообщения AES-256-GCM
function encrypt(message, sharedSecret) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', sharedSecret.slice(0, 32), iv);
    
    let encrypted = cipher.update(message, 'utf8');
    encrypted = Buffer.concat([encrypted, cipher.final()]);
    const authTag = cipher.getAuthTag();
    
    // Формат: [IV (12 байт)] [Auth Tag (16 байт)] [Encrypted Data]
    return Buffer.concat([iv, authTag, encrypted]);
}

// Расшифровка сообщения AES-256-GCM
function decrypt(encryptedData, sharedSecret) {
    const iv = encryptedData.slice(0, 12);
    const authTag = encryptedData.slice(12, 28);
    const encrypted = encryptedData.slice(28);
    
    const decipher = crypto.createDecipheriv('aes-256-gcm', sharedSecret.slice(0, 32), iv);
    decipher.setAuthTag(authTag);
    
    let decrypted = decipher.update(encrypted);
    decrypted = Buffer.concat([decrypted, decipher.final()]);
    
    return decrypted.toString('utf8');
}

// Функция для периодического пинга
function startPingInterval(peerId) {
    const interval = setInterval(() => {
        const conn = connections.get(peerId);
        if (!conn) {
            clearInterval(interval);
            return;
        }
        
        try {
            const pingMessage = JSON.stringify({ type: 'ping', timestamp: Date.now() });
            const encrypted = encrypt(pingMessage, conn.sharedSecret);
            conn.ws.send(encrypted);
        } catch (err) {
            console.error(`Ошибка отправки пинга ${peerId}:`, err.message);
        }
    }, 3000); // Пинг каждые 3 секунды
}

// Обработка входящего соединения
function handleIncomingConnection(ws) {
    console.log('Входящее соединение...');
    
    const dh = generateDH();
    let sharedSecret = null;
    let peerId = null;
    
    // Отправляем наш публичный ключ
    const handshake = {
        type: 'handshake',
        prime: dh.getPrime().toString('base64'),
        generator: dh.getGenerator().toString('base64'),
        publicKey: dh.getPublicKey().toString('base64')
    };
    ws.send(JSON.stringify(handshake));
    
    ws.on('message', (data) => {
        try {
            if (!sharedSecret) {
                // Получаем публичный ключ собеседника
                const response = JSON.parse(data.toString());
                if (response.type === 'handshake_response') {
                    const peerPublicKey = Buffer.from(response.publicKey, 'base64');
                    sharedSecret = crypto.createHash('sha256')
                        .update(dh.computeSecret(peerPublicKey))
                        .digest();
                    
                    peerId = response.peerId || 'unknown';
                    connections.set(peerId, { ws, sharedSecret, ping: null, lastPingTime: null });
                    console.log(`Установлено зашифрованное соединение с ${peerId}`);
                    
                    // Запускаем периодический пинг
                    startPingInterval(peerId);
                }
            } else {
                // Расшифровываем сообщение
                const decrypted = decrypt(data, sharedSecret);
                const message = JSON.parse(decrypted);
                
                if (message.type === 'text') {
                    console.log(`\n[${peerId}]: ${message.content}`);
                    console.log('> ');
                } else if (message.type === 'ping') {
                    // Отвечаем на пинг
                    const pongMessage = JSON.stringify({ type: 'pong', timestamp: message.timestamp });
                    const encrypted = encrypt(pongMessage, sharedSecret);
                    ws.send(encrypted);
                } else if (message.type === 'pong') {
                    // Обновляем пинг
                    const conn = connections.get(peerId);
                    if (conn) {
                        conn.ping = Date.now() - message.timestamp;
                    }
                }
            }
        } catch (err) {
            console.error('Ошибка обработки сообщения:', err.message);
        }
    });
    
    ws.on('close', () => {
        if (peerId) {
            connections.delete(peerId);
            console.log(`\nСоединение с ${peerId} закрыто`);
        }
    });
    
    ws.on('error', (err) => {
        console.error('Ошибка WebSocket:', err.message);
    });
}

// Подключение к другому узлу
async function connectToPeer(peerCode) {
    try {
        const { ip, port } = decodeAddress(peerCode);
        console.log(`Подключение к ${ip}:${port}...`);
        
        const ws = new WebSocket(`ws://${ip}:${port}`);
        const dh = generateDH();
        let sharedSecret = null;
        
        ws.on('open', () => {
            console.log('Соединение установлено, выполняется handshake...');
        });
        
        ws.on('message', (data) => {
            try {
                if (!sharedSecret) {
                    const handshake = JSON.parse(data.toString());
                    if (handshake.type === 'handshake') {
                        // Создаем DH с параметрами от сервера
                        const serverDH = crypto.createDiffieHellman(
                            Buffer.from(handshake.prime, 'base64'),
                            Buffer.from(handshake.generator, 'base64')
                        );
                        serverDH.generateKeys();
                        
                        const peerPublicKey = Buffer.from(handshake.publicKey, 'base64');
                        sharedSecret = crypto.createHash('sha256')
                            .update(serverDH.computeSecret(peerPublicKey))
                            .digest();
                        
                        // Отправляем наш публичный ключ
                        const response = {
                            type: 'handshake_response',
                            publicKey: serverDH.getPublicKey().toString('base64'),
                            peerId: encodeAddress(externalIP, p2pPort)
                        };
                        ws.send(JSON.stringify(response));
                        
                        connections.set(peerCode, { ws, sharedSecret, ping: null, lastPingTime: null });
                        console.log('Зашифрованное соединение установлено!');
                        console.log('Теперь вы можете отправлять сообщения.');
                        
                        // Запускаем периодический пинг
                        startPingInterval(peerCode);
                    }
                } else {
                    // Расшифровываем сообщение
                    const decrypted = decrypt(data, sharedSecret);
                    const message = JSON.parse(decrypted);
                    
                    if (message.type === 'text') {
                        console.log(`\n[${peerCode}]: ${message.content}`);
                        console.log('> ');
                    } else if (message.type === 'ping') {
                        // Отвечаем на пинг
                        const pongMessage = JSON.stringify({ type: 'pong', timestamp: message.timestamp });
                        const encrypted = encrypt(pongMessage, sharedSecret);
                        ws.send(encrypted);
                    } else if (message.type === 'pong') {
                        // Обновляем пинг
                        const conn = connections.get(peerCode);
                        if (conn) {
                            conn.ping = Date.now() - message.timestamp;
                        }
                    }
                }
            } catch (err) {
                console.error('Ошибка обработки сообщения:', err.message);
            }
        });
        
        ws.on('close', () => {
            connections.delete(peerCode);
            console.log(`\nСоединение с ${peerCode} закрыто`);
        });
        
        ws.on('error', (err) => {
            console.error('Ошибка подключения:', err.message);
        });
        
    } catch (err) {
        console.error('Ошибка подключения к узлу:', err.message);
    }
}

// Отправка сообщения всем подключенным узлам
function sendMessage(text) {
    if (connections.size === 0) {
        console.log('Нет активных соединений. Сначала подключитесь к узлу.');
        return;
    }
    
    const message = {
        type: 'text',
        content: text,
        timestamp: Date.now()
    };
    
    const messageJson = JSON.stringify(message);
    
    for (const [peerId, { ws, sharedSecret }] of connections) {
        try {
            const encrypted = encrypt(messageJson, sharedSecret);
            ws.send(encrypted);
        } catch (err) {
            console.error(`Ошибка отправки сообщения ${peerId}:`, err.message);
        }
    }
}

// CLI интерфейс
function startCLI() {
    const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout,
        prompt: '> '
    });
    
    console.log('\nКоманды:');
    console.log('  /connect <код> - подключиться к узлу');
    console.log('  /list - список активных соединений');
    console.log('  /localcode - показать код для локального подключения');
    console.log('  /exit - выход');
    console.log('  Любой другой текст - отправить сообщение\n');
    
    rl.prompt();
    
    rl.on('line', async (line) => {
        const input = line.trim();
        
        if (input.startsWith('/connect ')) {
            const peerCode = input.substring(9).trim();
            await connectToPeer(peerCode);
        } else if (input === '/list') {
            if (connections.size === 0) {
                console.log('Нет активных соединений');
            } else {
                console.log('Активные соединения:');
                for (const [peerId, conn] of connections) {
                    const pingStr = conn.ping !== null ? `${conn.ping}ms` : 'измеряется...';
                    console.log(`  - ${peerId} (пинг: ${pingStr})`);
                }
            }
        } else if (input === '/localcode') {
            const localIP = getLocalIP();
            const localCode = encodeAddress(localIP, p2pPort);
            console.log('\n' + '='.repeat(50));
            console.log(`Локальный код для подключения: ${localCode}`);
            console.log(`(Используйте для тестирования в локальной сети)`);
            console.log('='.repeat(50) + '\n');
        } else if (input === '/exit') {
            console.log('Завершение работы...');
            process.exit(0);
        } else if (input.length > 0) {
            sendMessage(input);
        }
        
        rl.prompt();
    });
}

// Очистка ресурсов при завершении
async function cleanup() {
    console.log('\nЗакрытие портов...');
    
    if (wss) {
        wss.close();
    }
    
    for (const { ws } of connections.values()) {
        ws.close();
    }
    
    if (client && p2pPort) {
        try {
            await client.portUnmapping({ public: p2pPort });
            console.log(`Порт ${p2pPort} закрыт`);
        } catch (err) {
            console.error('Ошибка закрытия порта:', err.message);
        }
    }
    
    process.exit(0);
}

// Основная функция
async function main() {
    console.log('N Мессенджер запускается...\n');
    
    // Инициализация UPnP клиента
    client = natUpnp.createClient();
    
    try {
        // Генерируем случайный порт для P2P
        p2pPort = Math.floor(Math.random() * (64000 - 32000 + 1)) + 32000;
        
        // Получаем внешний IP
        try {
            externalIP = await getExternalIP();
            console.log(`Внешний IP: ${externalIP}`);
        } catch (err) {
            console.log('Не удалось получить внешний IP через API');
            externalIP = getLocalIP();
            console.log(`Используется локальный IP: ${externalIP}`);
        }
        
        // Пробрасываем порт через UPnP
        const instanceId = Math.floor(Math.random() * 16) + 1;
        console.log(`Проброс порта ${p2pPort}...`);
        try {
            await client.portMapping({
                public: p2pPort,
                private: p2pPort,
                ttl: 0,
                description: `P2P Messenger ${instanceId}`
            });
            console.log(`Порт ${p2pPort} успешно пробросан через UPnP (экземпляр ${instanceId})`);
        } catch (err) {
            console.log('UPnP недоступен, используется прямое подключение');
        }
        
        // Создаем WebSocket сервер
        wss = new WebSocketServer({ port: p2pPort });
        console.log(`WebSocket сервер запущен на порту ${p2pPort}`);
        
        wss.on('connection', handleIncomingConnection);
        
        // Генерируем и выводим код для подключения
        const myCode = encodeAddress(externalIP, p2pPort);
        console.log('\n' + '='.repeat(50));
        console.log(`Ваш код для подключения: ${myCode}`);
        console.log('='.repeat(50) + '\n');
        
        // Запускаем CLI
        startCLI();
        
    } catch (err) {
        console.error('Ошибка инициализации:', err.message);
        console.log('\nВозможные причины:');
        console.log('  - UPnP не поддерживается роутером');
        console.log('  - UPnP отключен в настройках роутера');
        console.log('  - Порт уже используется');
        process.exit(1);
    }
}

// Обработка сигналов завершения
process.on('SIGINT', cleanup);
process.on('SIGTERM', cleanup);
process.on('exit', cleanup);

// Запуск приложения
main().catch(console.error);
