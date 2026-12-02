// Détecteur de tous appareils v8.0 — serveur Node.js sans dépendance
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const dgram = require('dgram');
const { exec } = require('child_process');

const PORT = process.env.PORT || 3000;
const PUBLIC = __dirname; // index.html est à la racine (compatible GitHub Pages)
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml'
};

// Interfaces réseau locales (IPv4)
function getInterfaces() {
  const out = [];
  const ifs = os.networkInterfaces();
  for (const name in ifs) {
    for (const i of ifs[name] || []) {
      if (i.family === 'IPv4' && !i.internal) {
        out.push({ name, address: i.address, mac: i.mac, netmask: i.netmask });
      }
    }
  }
  return out;
}

// Envoie un petit paquet UDP à chaque IP du /24 pour remplir la table ARP
function sweep(ip) {
  return new Promise((resolve) => {
    const base = ip.split('.').slice(0, 3).join('.');
    const sock = dgram.createSocket('udp4');
    sock.on('error', () => {});
    const buf = Buffer.from('ping');
    for (let i = 1; i < 255; i++) sock.send(buf, 9, `${base}.${i}`, () => {});
    setTimeout(() => { try { sock.close(); } catch (e) {} resolve(); }, 1200);
  });
}

// Lit la table ARP (Linux/Android) ou `arp -a` en secours
function readArp() {
  return new Promise((resolve) => {
    fs.readFile('/proc/net/arp', 'utf8', (err, txt) => {
      if (!err && txt) {
        const rows = txt.trim().split('\n').slice(1).map((l) => l.split(/\s+/))
          .filter((c) => c[3] && c[3] !== '00:00:00:00:00:00')
          .map((c) => ({ ip: c[0], mac: c[3], iface: c[5] }));
        return resolve(rows);
      }
      exec('arp -a', { timeout: 4000 }, (e, out) => {
        if (e || !out) return resolve([]);
        const rows = [];
        out.split('\n').forEach((l) => {
          const m = l.match(/(\d+\.\d+\.\d+\.\d+).*?([0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5})/i);
          if (m) rows.push({ ip: m[1], mac: m[2], iface: '' });
        });
        resolve(rows);
      });
    });
  });
}

async function apiNetwork() {
  const interfaces = getInterfaces();
  if (interfaces[0]) await sweep(interfaces[0].address);
  const devices = await readArp();
  return { host: os.hostname(), interfaces, devices };
}

const server = http.createServer(async (req, res) => {
  const url = req.url.split('?')[0];

  if (url === '/api/network') {
    try {
      const data = await apiNetwork();
      res.writeHead(200, { 'Content-Type': TYPES['.json'] });
      return res.end(JSON.stringify(data));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': TYPES['.json'] });
      return res.end(JSON.stringify({ error: e.message }));
    }
  }

  // Seule la page d'accueil est servie (server.js et package.json restent privés)
  if (url !== '/' && url !== '/index.html') { res.writeHead(404); return res.end('Introuvable'); }

  fs.readFile(path.join(PUBLIC, 'index.html'), (err, data) => {
    if (err) { res.writeHead(404); return res.end('Introuvable'); }
    res.writeHead(200, { 'Content-Type': TYPES['.html'] });
    res.end(data);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Détecteur de tous appareils v8.0 → http://localhost:${PORT}`);
  getInterfaces().forEach((i) => console.log(`Sur le réseau : http://${i.address}:${PORT}`));
});
