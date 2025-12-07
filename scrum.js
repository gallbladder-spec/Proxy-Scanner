const net = require('net');
const { promisify } = require('util');
const readline = require('readline');
const fs = require('fs');
const { once } = require('events');
const timeout = promisify(setTimeout);

const args = process.argv.slice(2);
const type = (args[0] || 'http').toLowerCase();
const verbose = args.includes('-v');

const CONCURRENCY = 10000;
const TIMEOUT = 4000;
let active = 0;
let tested = 0;
let working = 0;

const OUTPUT_FILE = 'scum.txt';

const rl = readline.createInterface({
  input: process.stdin,
  terminal: false
});

const authCombos = [
  { user: 'admin', pass: 'admin' },
  { user: 'root', pass: 'root' },
  { user: 'user', pass: 'user' },
  { user: 'test', pass: 'test' },
  { user: '', pass: '' }
];

function log(ip, port, status, extra = '') {
  if (verbose || status === '[+] WORKING') {
    console.log(`${ip}:${port} | ${status} ${extra}`.trim());
  }
}

function saveProxy(ip, port, user = null, pass = null) {
  const authPart = (user && pass) ? ` ${user}:${pass}` : '';
  const line = `IP=${ip} Port=${port}${authPart}`;
  fs.appendFileSync(OUTPUT_FILE, line + '\n');
  working++;
  log(ip, port, '[+]', authPart || '(no auth)');
}

function startDedupeThread() {
  const dedupe = () => {
    if (!fs.existsSync(OUTPUT_FILE)) return;
    const lines = new Set();
    const tempFile = OUTPUT_FILE + '.tmp';
    const rlDedupe = readline.createInterface({
      input: fs.createReadStream(OUTPUT_FILE),
      crlfDelay: Infinity
    });
    rlDedupe.on('line', line => {
      line = line.trim();
      if (line) lines.add(line);
    });
    rlDedupe.on('close', () => {
      const sorted = Array.from(lines).sort();
      fs.writeFileSync(tempFile, sorted.join('\n') + '\n');
      fs.renameSync(tempFile, OUTPUT_FILE);
      console.log(`\n[Dedupe] ${lines.size} unique proxies`);
    });
  };
  const scheduleNext = () => {
    const delay = 12000 + Math.random() * 8000;
    setTimeout(() => { dedupe(); scheduleNext(); }, delay);
  };
  scheduleNext();
}
startDedupeThread();

async function testHTTP(ip, port) {
  return new Promise(resolve => {
    const socket = net.connect(port, ip);
    let resolved = false;
    const done = (works) => {
      if (resolved) return;
      resolved = true;
      socket.destroy();
      resolve(works);
    };
    socket.setTimeout(TIMEOUT);
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
    socket.once('connect', () => {
      socket.write('GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n');
    });
    let buffer = '';
    socket.on('data', data => {
      buffer += data.toString();
      if (buffer.includes('HTTP/1.')) done(true);
      else if (buffer.length > 8192) done(false);
    });
    setTimeout(() => done(false), TIMEOUT + 500);
  });
}

async function testSOCKS5(ip, port) { // V0.2
  const socket = net.connect(port, ip);

  const timeoutPromise = new Promise(r => setTimeout(() => r(false), TIMEOUT));
  const testPromise = new Promise(async resolve => {
    try {
      socket.write(Buffer.from([0x05, 0x02, 0x00, 0x02]));
      const greeting = await once(socket, 'data');
      if (greeting[1] === 0x00) return await connect(null);
      if (greeting[1] === 0x02) {
        for (const {user, pass} of authCombos) {
          if (await doAuth(user, pass)) return await connect({user, pass});
        }
        return resolve(false);
      }
      resolve(false);
    } catch (e) { resolve(false); }
  });
  const result = await Promise.race([testPromise, timeoutPromise]);
  socket.destroy();
  return result;
  async function doAuth(user, pass) {
    const u = Buffer.from(user);
    const p = Buffer.from(pass);
    const authPkt = Buffer.alloc(3 + u.length + p.length);
    authPkt[0] = 0x01;
    authPkt[1] = u.length; u.copy(authPkt, 2);
    authPkt[2 + u.length] = p.length; p.copy(authPkt, 3 + u.length);
    socket.write(authPkt);
    const resp = await once(socket, 'data');
    return resp[1] === 0x00;
  }

  async function connect(auth) {
    const pkt = Buffer.from([0x05, 0x01, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x35]);
    socket.write(pkt);
    const reply = await once(socket, 'data');
    const success = reply[1] === 0x00;
    if (success && auth) saveProxy(ip, port, auth.user, auth.pass);
    else if (success) saveProxy(ip, port);
    return success;
  }
}
async function testSOCKS4(ip, port) { // V0.2
  return new Promise(resolve => {
    const socket = net.connect(port, ip);
    let resolved = false;
    const done = (works) => {
      if (resolved) return;
      resolved = true;
      socket.destroy();
      if (works) saveProxy(ip, port);
      resolve(works);
    };
    socket.setTimeout(TIMEOUT);
    socket.on('timeout', () => done(false));
    socket.on('error',   () => done(false));
    socket.on('connect', () => {
      const packet = Buffer.from([
        0x04, 0x01,
        0x00, 0x50,
        0x01, 0x01, 0x01, 0x01,
        0x75, 0x73, 0x65, 0x72, 0x00
      ]);
      socket.write(packet);
    });
    socket.once('data', data => {
      if (data.length >= 2 && data[1] === 0x5a) done(true);
      else done(false);
    });
    setTimeout(() => done(false), TIMEOUT);
  });
}

async function scan(ip, port) {
  active++;
  tested++;
  let works = false;
  try {
    if (type === 'http') works = await testHTTP(ip, port);
    else if (type === 'sock5') works = await testSOCKS5(ip, port);
    else if (type === 'sock4') works = await testSOCKS4(ip, port);
    if (!works && verbose) log(ip, port, '[-] DEAD');
  } catch (e) {
    if (verbose) log(ip, port, '[-] ERROR');
  }
  active--;
}

async function processLine(line) {
  line = line.trim();
  if (!line) return;
  const parts = line.split(':');
  const ip = parts[0];
  const port = parts[1] ? parseInt(parts[1]) : (type === 'http' ? 8080 : 1080);
  while (active >= CONCURRENCY) await timeout(10);
  scan(ip, port);
}

rl.on('line', processLine);
rl.on('close', () => {
  const interval = setInterval(() => {
    if (active === 0) {
      console.log(`\nFinished | Tested: ${tested} | Working: ${working}`);
      clearInterval(interval);
      process.exit(0);
    }
  }, 1000);
});

setInterval(() => {
  process.stdout.write(`\rTested: ${tested} | Working: ${working} | Active: ${active}     `);
}, 5000).unref();

console.log(`Starting ${type.toUpperCase()} | Cons: ${CONCURRENCY} | V: ${verbose?'ON':'OFF'}`);
