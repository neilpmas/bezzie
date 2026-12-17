#!/usr/bin/env bash
# Checks the published package works outside a bundler. Packs bezzie and
# installs the tarball into a throwaway project (with the Hono version
# installed here), then:
#   1. type-checks an ESM app under NodeNext, skipLibCheck off, no Cloudflare
#      types, with the DOM lib, and again with @types/node and no DOM;
#   2. runs it in plain Node, making one request;
#   3. require()s every entry point from CommonJS.
# Run after `npm run build`.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

hono=$(node -p 'require(process.argv[1]).version' "$root/node_modules/hono/package.json")
(cd "$root" && npm pack --silent --pack-destination "$dir" > /dev/null)
tarballs=("$dir"/*.tgz)
if [ "${#tarballs[@]}" -ne 1 ] || [ ! -f "${tarballs[0]}" ]; then
  echo "expected one tarball in $dir" >&2
  exit 1
fi

cd "$dir"
echo '{ "name": "consumer", "private": true, "type": "module" }' > package.json
npm install --silent --no-fund --no-audit "${tarballs[0]}" "hono@$hono" @types/node

cat > tsconfig.json <<'JSON'
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "lib": ["ES2022", "DOM"],
    "types": [],
    "strict": true,
    "skipLibCheck": false,
    "outDir": "out"
  },
  "include": ["app.ts"]
}
JSON

cat > app.ts <<'TS'
import { Hono } from 'hono'
import { createBezzie, memoryAdapter, type Variables, type CloudflareKVBinding } from 'bezzie'
import { cloudflareKVAdapter } from 'bezzie/cloudflare'
import { redisAdapter } from 'bezzie/redis'
import { memoryAdapter as memoryAdapterFromSubpath } from 'bezzie/memory'

const kv: CloudflareKVBinding = { get: async () => null, put: async () => {}, delete: async () => {} }
for (const factory of [cloudflareKVAdapter(kv), memoryAdapterFromSubpath()]) {
  if (typeof factory !== 'function') throw new Error('adapter factory is not a function')
}
if (typeof redisAdapter !== 'function') throw new Error('redisAdapter is not a function')

const auth = createBezzie({
  issuer: 'https://example.auth0.com/',
  clientId: 'id',
  clientSecret: 'secret',
  audience: 'api',
  baseUrl: 'http://localhost:8787',
  adapter: memoryAdapter(),
  secureCookies: false,
})
const app = new Hono<{ Variables: Variables }>()
app.route('/auth', auth.routes())
app.use('/api/*', auth.middleware())
app.get('/api/me', (c) => c.json(c.get('user')))

const res = await app.request('/api/me')
if (res.status !== 401) throw new Error(`expected 401 without a session, got ${res.status}`)
console.log('bezzie package OK in plain Node with hono __HONO__')
TS
sed -i.bak "s/__HONO__/$hono/" app.ts && rm app.ts.bak

"$root/node_modules/.bin/tsc" -p .

# A Node project with Node's types and no DOM lib.
cat > tsconfig.node.json <<'JSON'
{
  "extends": "./tsconfig.json",
  "compilerOptions": { "lib": ["ES2022"], "types": ["node"], "noEmit": true }
}
JSON
"$root/node_modules/.bin/tsc" -p tsconfig.node.json

node out/app.js

# CommonJS: require() of every entry point (Node 22+ loads ESM this way).
mkdir cjs
echo '{ "type": "commonjs" }' > cjs/package.json
cat > cjs/check.js <<'JS'
for (const entry of ['bezzie', 'bezzie/cloudflare', 'bezzie/redis', 'bezzie/memory']) {
  const mod = require(entry)
  if (Object.keys(mod).length === 0) throw new Error(`require('${entry}') returned no exports`)
}
console.log('bezzie package OK from CommonJS require()')
JS
node cjs/check.js
