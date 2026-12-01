import express from 'express'
import http from 'node:http'
import path from 'node:path'

import { ApiError, documentsRouter } from './routes/documents.js'

const RENDERER_DIR = path.join(import.meta.dirname, '..', 'renderer')

/**
 * Serves the API and the frontend on a loopback port picked by the OS. The
 * window then loads that URL, so the frontend is ordinary same-origin web
 * code — no CORS, no injected base URL, no `file://` restrictions.
 *
 * `port` 0 lets the OS pick. The app passes a fixed port because the page's
 * localStorage (theme, language, sidebar state…) is keyed by origin, and a new
 * port every launch would forget all of it. If that port is taken it falls
 * back to an OS-picked one rather than failing to start.
 *
 * @returns {Promise<{url: string, close: () => Promise<void>}>}
 */
export function startServer(db, { saveFile, port = 0 }) {
  const app = express()

  app.use(rejectForeignRequests)
  app.use('/api/documents', documentsRouter(db, { saveFile }))
  app.use(express.static(RENDERER_DIR))

  app.use((_req, res) => {
    res.status(404).type('text/plain').send('Not Found')
  })

  // eslint-disable-next-line no-unused-vars -- Express needs the 4-arg shape.
  app.use((err, _req, res, _next) => {
    const status = err instanceof ApiError ? err.status : 500
    if (status === 500) console.error(err)
    res.status(status).json({ error: err.message })
  })

  return listen(app, port).catch((err) => {
    if (port === 0 || err.code !== 'EADDRINUSE') throw err
    return listen(app, 0)
  })
}

/**
 * Loopback alone does not keep web pages out: any site open in the user's
 * browser can aim requests at 127.0.0.1. Two checks close that off.
 *
 * - Host: DNS rebinding points an attacker's domain at 127.0.0.1, which makes
 *   their page same-origin with this server and lets it read every response.
 *   The browser still sends the attacker's domain as `Host`, so anything other
 *   than a loopback name on our own port is refused.
 * - Origin: a cross-site page can still send "simple" requests (form posts,
 *   `text/plain` fetches) without a CORS preflight. It cannot read the answer,
 *   but the write would go through. Browsers attach `Origin` to those, so a
 *   request carrying one that is not ours is refused. Requests without it
 *   (curl, same-origin GETs) are left alone — they cannot come from another
 *   site.
 *
 * The port is read off the socket rather than closed over, because `listen`
 * may fall back to an OS-picked port.
 */
function rejectForeignRequests(req, res, next) {
  const port = req.socket.localPort
  const allowedHosts = [`127.0.0.1:${port}`, `localhost:${port}`]

  const host = req.headers.host?.toLowerCase()
  if (!allowedHosts.includes(host)) {
    res.status(403).type('text/plain').send('Forbidden host')
    return
  }

  const origin = req.headers.origin
  if (origin !== undefined && !allowedHosts.some((h) => origin.toLowerCase() === `http://${h}`)) {
    res.status(403).type('text/plain').send('Forbidden origin')
    return
  }

  next()
}

function listen(app, port) {
  return new Promise((resolve, reject) => {
    // Plain http.Server rather than app.listen: Express 5 hands listen errors
    // to the success callback, which would swallow EADDRINUSE.
    const server = http.createServer(app)
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => {
      const actual = server.address().port
      resolve({
        url: `http://127.0.0.1:${actual}/`,
        close: () => new Promise((done) => server.close(done)),
      })
    })
  })
}
