import http from 'node:http';
import { formatHtml } from './html.js';

/**
 * Start a strictly loopback-only (`127.0.0.1`) local dashboard server serving the
 * standalone HTML report, JSON API (`/api/report`), and on-demand rescan (`POST /api/rescan`).
 * Zero external dependencies, zero public network binding.
 * @param {() => Promise<Array<any>> | Array<any>} runScan
 * @param {{ port?: number, version?: string }} [options]
 * @returns {Promise<{ server: http.Server, url: string }>}
 */
export function startLocalDashboard(runScan, options = {}) {
  const port = options.port ?? 4321;
  const version = options.version ?? '0.5.0';
  let currentReports = [];

  const server = http.createServer(async (req, res) => {
    const reqUrl = req.url ?? '/';
    try {
      if (reqUrl === '/api/report' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ schemaVersion: 1, tool: 'prlock', reports: currentReports }));
        return;
      }
      if (reqUrl === '/api/rescan' && req.method === 'POST') {
        currentReports = await runScan();
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, count: currentReports.length }));
        return;
      }
      if (reqUrl === '/' || reqUrl.startsWith('/?')) {
        const html = formatHtml(currentReports, { version });
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Not found');
    } catch (err) {
      res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: err.message }));
    }
  });

  return (async () => {
    currentReports = await runScan();
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    return { server, url: `http://127.0.0.1:${actualPort}` };
  })();
}
