const http = require('http');
const fs = require('fs');
const path = require('path');

const MAP_DIR = __dirname;
const PORT = 3000;
http.createServer((req, res) => {
  // Only allow .map file requests e.g. /EU-2025.2-15162.map
  const filename = path.basename(req.url);
  if (!filename.endsWith('.7z')) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not found. Request a .map, .rom1, or .7z file.');
  }

  const filePath = path.join(MAP_DIR, filename);

  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end(`File not found: ${filename}`);
  }

  const stat = fs.statSync(filePath);
  const fileSize = stat.size;
  const range = req.headers.range;

  const headers = {
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Accept-Ranges': 'bytes',
  };

  if (range) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : fileSize - 1;
    const chunkSize = end - start + 1;

    res.writeHead(206, {
      ...headers,
      'Content-Range': `bytes ${start}-${end}/${fileSize}`,
      'Content-Length': chunkSize,
    });

    fs.createReadStream(filePath, { start, end }).pipe(res);
  } else {
    res.writeHead(200, {
      ...headers,
      'Content-Length': fileSize,
    });

    fs.createReadStream(filePath).pipe(res);
  }

  console.log(`[${new Date().toISOString()}] Serving ${filename} (${(fileSize / 1024 / 1024 / 1024).toFixed(2)} GB)`);

}).listen(PORT, () => {
  // List available map files on startup
  const files = fs.readdirSync(MAP_DIR).filter(f => f.endsWith('.map') || f.endsWith('.rom1') || f.endsWith('.7z'));
  console.log(`Server running on http://localhost:${PORT}`);
  console.log('Available files:');
  files.forEach(f => {
    const size = (fs.statSync(path.join(MAP_DIR, f)).size / 1024 / 1024 / 1024).toFixed(2);
    console.log(`  http://localhost:${PORT}/${f}  (${size} GB)`);
  });
});
