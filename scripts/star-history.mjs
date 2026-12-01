import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'

const history = execFileSync('gh', [
  'api', '--paginate', '--slurp', 'repos/erkamyaman/safe-anything/stargazers/history?per_page=30',
], { encoding: 'utf8' })

const perDay = new Map()
for (const { week, days } of JSON.parse(history).flat()) {
  days.forEach((stars, offset) => {
    if (stars > 0) {
      const day = new Date((week + offset * 86400) * 1000).toISOString().slice(0, 10)
      perDay.set(day, stars)
    }
  })
}

const days = [...perDay.keys()].sort()
const left = 70, right = 766, top = 58, bottom = 202
const total = [...perDay.values()].reduce((sum, n) => sum + n, 0)
const start = Date.parse(days[0]) - 86400000
const end = Date.parse(days.at(-1))
const y = (n) => Math.round(bottom - (bottom - top) * n / Math.max(1, total))

// Keep the last cumulative count per pixel column so long histories stay small.
const columns = new Map()
let count = 0
for (const day of days) {
  count += perDay.get(day)
  const x = left + Math.round((right - left) * (Date.parse(day) - start) / (end - start))
  columns.set(x, count)
}
const line = [...columns].map(([x, n]) => `H${x}V${y(n)}`).join('')

function chart({ background, text, muted, grid, accent }) {
  const ticks = [...new Set([0, Math.round(total / 2), total])]
  const data = total ? `
  ${ticks.map(n => `<path d="M${left} ${y(n)}H${right}" stroke="${grid}"/>
  <text x="${left - 12}" y="${y(n) + 5}" text-anchor="end">${n}</text>`).join('\n  ')}
  <path d="M${left} ${bottom}${line}" stroke="${accent}" stroke-width="3" fill="none"/>
  <text x="${left}" y="230">${new Date(start).toISOString().slice(0, 10)}</text>
  <text x="${right}" y="230" text-anchor="end">${days.at(-1)}</text>` : `
  <text x="400" y="130" text-anchor="middle">No stars yet</text>`
  return `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="250" viewBox="0 0 800 250" role="img" aria-labelledby="title">
  <title id="title">Star history of safe-anything: ${total} GitHub stars</title>
  <rect width="800" height="250" rx="12" fill="${background}"/>
  <g font-family="system-ui, sans-serif">
    <text x="26" y="35" font-size="21" font-weight="600" fill="${text}">GitHub stars</text>
    <g fill="${muted}" font-size="15">${data}
    </g>
  </g>
</svg>
`
}

for (const [name, theme] of [
  ['star-history.svg', { background: '#ffffff', text: '#1f2328', muted: '#59636e', grid: '#d1d9e0', accent: '#b74e20' }],
  ['star-history-dark.svg', { background: '#0d1117', text: '#f0f6fc', muted: '#b1bac4', grid: '#3d444d', accent: '#f08853' }],
]) {
  writeFileSync(new URL(`../docs/assets/${name}`, import.meta.url), chart(theme))
}
