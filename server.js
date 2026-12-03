import express from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

const PORT = Number(process.env.PORT ?? 3000);
const DATA_DIR = process.env.DATA_DIR ?? '/data';
const POSTS_DIR = path.join(DATA_DIR, 'posts');
const IMAGES_DIR = path.join(DATA_DIR, 'images');
const API_TOKEN = process.env.API_TOKEN ?? '';
const MAX_POSTS = 1000;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,79}$/;
const LANGS = new Set(['hu', 'en']);
const FILE_RE = /^(?<slug>[a-z0-9][a-z0-9-]{0,79})\.(?<lang>hu|en)\.json$/;
const IMAGE_NAME_RE = /^[a-z0-9][a-z0-9-]{0,120}\.(png|jpe?g|webp|gif|avif)$/;
const MIME_BY_EXT = {
	'.png': 'image/png',
	'.jpg': 'image/jpeg',
	'.jpeg': 'image/jpeg',
	'.webp': 'image/webp',
	'.gif': 'image/gif',
	'.avif': 'image/avif'
};

if (API_TOKEN.length < 24) {
	console.error('API_TOKEN hiányzik vagy rövid (legalább 24 karakter kell).');
	process.exit(1);
}

const app = express();
app.disable('x-powered-by');
// The API answers JSON, never a document: a browser must not sniff HTML into it.
app.use((_req, res, next) => {
	res.set('x-content-type-options', 'nosniff');
	next();
});
// One proxy hop (Railway's edge) sets X-Forwarded-For; trusting more would let
// a client pick its own rate-limit key.
app.set('trust proxy', 1);
// Parsed only after the token check, so an unauthenticated request never makes
// the process parse a body. The image route does the same with its raw parser.
const jsonBody = express.json({ limit: MAX_BODY_BYTES });

// --- hitelesítés: Bearer token, időzítés-biztos összehasonlítás, hibás próbák lassítása
// A limit szándékosan globális, nem címenkénti: az API-nak egyetlen tokenje van,
// és néhány kimenő címről hívják, így a címenkénti számlálót egy hamisított
// X-Forwarded-For megkerülné, és a valódi admint is kizárhatná.
const FAIL_WINDOW_MS = 60 * 1000;
const FAIL_LIMIT = 30;
let failWindow = { start: 0, count: 0 };

function tooManyFailures() {
	const now = Date.now();
	if (now - failWindow.start > FAIL_WINDOW_MS) failWindow = { start: now, count: 0 };
	return failWindow.count >= FAIL_LIMIT;
}

function noteFailure() {
	const now = Date.now();
	if (now - failWindow.start > FAIL_WINDOW_MS) failWindow = { start: now, count: 0 };
	failWindow.count += 1;
}

function sameToken(a, b) {
	// Comparing digests is constant-time and does not reveal the token length,
	// which comparing the raw buffers would (the lengths decide first).
	const left = crypto.createHash('sha256').update(a).digest();
	const right = crypto.createHash('sha256').update(b).digest();
	return crypto.timingSafeEqual(left, right);
}

function requireToken(req, res, next) {
	const header = req.get('authorization') ?? '';
	const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';

	// A correct token is never throttled: failed attempts must not lock the
	// admin out.
	if (token && sameToken(token, API_TOKEN)) {
		// Post bodies and the image list are not for shared caches; the image
		// GET below overrides this on purpose, since those files are public.
		res.set('cache-control', 'no-store');
		return next();
	}

	if (tooManyFailures()) {
		const wait = Math.ceil((FAIL_WINDOW_MS - (Date.now() - failWindow.start)) / 1000);
		return res.set('retry-after', String(wait)).status(429).json({ error: 'túl sok próbálkozás' });
	}

	noteFailure();
	res.status(401).json({ error: 'hitelesítés szükséges' });
}

// --- tárolás: egy JSON fájl nyelvenként, /data/posts/<slug>.<lang>.json
function postFile(slug, lang) {
	return path.join(POSTS_DIR, `${slug}.${lang}.json`);
}

async function readPost(slug, lang) {
	try {
		return JSON.parse(await fs.readFile(postFile(slug, lang), 'utf8'));
	} catch (err) {
		if (err.code === 'ENOENT') return null;
		throw err;
	}
}

async function writePost(post) {
	const target = postFile(post.slug, post.lang);
	const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
	const payload = JSON.stringify(post, null, 2);
	await fs.writeFile(tmp, payload, { encoding: 'utf8', mode: 0o600 });
	await fs.rename(tmp, target);
}

async function listPosts() {
	const names = await fs.readdir(POSTS_DIR).catch(() => []);
	const posts = [];

	for (const name of names) {
		const match = name.match(FILE_RE);
		if (!match?.groups) continue;

		const post = await readPost(match.groups.slug, match.groups.lang).catch(() => null);
		if (post) posts.push(post);
	}

	return posts.sort((a, b) => (b.date ?? '').localeCompare(a.date ?? ''));
}

// --- képek: a nyers kép a kérés törzse, /data/images/<név>
function imageFile(name) {
	return path.join(IMAGES_DIR, name);
}

function isImageName(name) {
	return typeof name === 'string' && IMAGE_NAME_RE.test(name);
}

function mimeForImage(name) {
	return MIME_BY_EXT[path.extname(name).toLowerCase()];
}

function canonicalExt(ext) {
	return ext === 'jpeg' ? 'jpg' : ext.toLowerCase();
}

/**
 * The uploaded bytes must match the declared extension: the form only accepts
 * images, so a file whose content is not that format is not what it claims.
 */
function sniffImage(buffer) {
	if (buffer.length < 12) return null;
	if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) return 'png';
	if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return 'jpg';

	const head = buffer.subarray(0, 12).toString('latin1');
	if (head.startsWith('GIF87a') || head.startsWith('GIF89a')) return 'gif';
	if (head.startsWith('RIFF') && head.slice(8, 12) === 'WEBP') return 'webp';
	if (buffer.subarray(4, 8).toString('latin1') === 'ftyp' && /avi[fs]/.test(buffer.subarray(8, 12).toString('latin1'))) {
		return 'avif';
	}

	return null;
}

async function writeImage(name, data) {
	const target = imageFile(name);
	const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
	await fs.writeFile(tmp, data, { mode: 0o600 });
	await fs.rename(tmp, target);
}

async function listImages() {
	const names = await fs.readdir(IMAGES_DIR).catch(() => []);
	const images = [];

	for (const name of names) {
		if (!isImageName(name)) continue;

		const stats = await fs.stat(imageFile(name)).catch(() => null);
		if (!stats?.isFile()) continue;

		images.push({ name, size: stats.size, updatedAt: stats.mtime.toISOString() });
	}

	return images.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, 200);
}

function parseLang(value) {
	if (value === undefined) return { lang: undefined, error: null };
	if (typeof value !== 'string' || !LANGS.has(value)) {
		return { lang: undefined, error: 'lang: hu vagy en' };
	}
	return { lang: value, error: null };
}

/** Reject 2026-13-99 and 2026-02-30, which the shape alone would let through. */
function isCalendarDate(value) {
	const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
	if (!match) return false;

	const year = Number(match[1]);
	const month = Number(match[2]);
	const day = Number(match[3]);
	const parsed = new Date(Date.UTC(year, month - 1, day));

	return (
		parsed.getUTCFullYear() === year &&
		parsed.getUTCMonth() === month - 1 &&
		parsed.getUTCDate() === day
	);
}

function validate(input) {
	if (!input || typeof input !== 'object') return 'JSON törzs kell';

	const { title, lang, date, description, tags, body } = input;

	if (typeof title !== 'string' || title.trim().length < 3 || title.length > 200) {
		return 'title: 3–200 karakter';
	}
	if (typeof lang !== 'string' || !LANGS.has(lang)) return 'lang: hu vagy en';
	if (date !== undefined && (typeof date !== 'string' || !isCalendarDate(date))) {
		return 'date: valós YYYY-MM-DD';
	}
	if (description !== undefined && (typeof description !== 'string' || description.length > 500)) {
		return 'description: max 500 karakter';
	}
	if (
		tags !== undefined &&
		(!Array.isArray(tags) ||
			tags.length > 20 ||
			tags.some((tag) => typeof tag !== 'string' || tag.length > 40))
	) {
		return 'tags: max 20 rövid címke';
	}
	if (typeof body !== 'string' || body.trim().length < 1 || body.length > 200000) {
		return 'body: 1–200 000 karakter';
	}

	return null;
}

// --- végpontok
app.get('/health', (_req, res) => res.json({ ok: true }));

app.get('/posts', requireToken, async (_req, res, next) => {
	try {
		res.json({ posts: await listPosts() });
	} catch (err) {
		next(err);
	}
});

app.get('/posts/:slug', requireToken, async (req, res, next) => {
	try {
		const slug = req.params.slug;
		if (!SLUG_RE.test(slug)) return res.status(400).json({ error: 'érvénytelen slug' });

		const { lang, error } = parseLang(req.query.lang);
		if (error) return res.status(400).json({ error });

		if (lang) {
			const post = await readPost(slug, lang);
			if (!post) return res.status(404).json({ error: 'nincs ilyen bejegyzés' });
			return res.json(post);
		}

		const posts = (await listPosts()).filter((post) => post.slug === slug);
		if (posts.length === 0) return res.status(404).json({ error: 'nincs ilyen bejegyzés' });
		res.json(posts);
	} catch (err) {
		next(err);
	}
});

app.put('/posts/:slug', requireToken, jsonBody, async (req, res, next) => {
	try {
		const slug = req.params.slug;
		if (!SLUG_RE.test(slug)) return res.status(400).json({ error: 'érvénytelen slug' });

		const problem = validate(req.body);
		if (problem) return res.status(400).json({ error: problem });

		const existing = await readPost(slug, req.body.lang);
		if (!existing && (await listPosts()).length >= MAX_POSTS) {
			return res.status(409).json({ error: `legfeljebb ${MAX_POSTS} bejegyzés` });
		}

		const now = new Date().toISOString();
		const post = {
			slug,
			lang: req.body.lang,
			title: req.body.title.trim(),
			description: (req.body.description ?? '').trim(),
			date: req.body.date ?? now.slice(0, 10),
			tags: (req.body.tags ?? []).map((tag) => tag.trim()).filter(Boolean),
			body: req.body.body,
			createdAt: existing?.createdAt ?? now,
			updatedAt: now
		};

		await writePost(post);
		res.status(existing ? 200 : 201).json(post);
	} catch (err) {
		next(err);
	}
});

app.delete('/posts/:slug', requireToken, async (req, res, next) => {
	try {
		const slug = req.params.slug;
		if (!SLUG_RE.test(slug)) return res.status(400).json({ error: 'érvénytelen slug' });

		const { lang, error } = parseLang(req.query.lang);
		if (error) return res.status(400).json({ error });

		let removed = 0;
		for (const code of lang ? [lang] : [...LANGS]) {
			try {
				await fs.unlink(postFile(slug, code));
				removed += 1;
			} catch (err) {
				if (err.code !== 'ENOENT') throw err;
			}
		}

		res.json({ removed });
	} catch (err) {
		next(err);
	}
});

// A kép törzse nyers bájt, így nem kell multipart feldolgozó a szolgáltatásba.
const imageBody = express.raw({
	type: ['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/avif'],
	limit: MAX_IMAGE_BYTES
});

app.get('/images', requireToken, async (_req, res, next) => {
	try {
		res.json({ images: await listImages() });
	} catch (err) {
		next(err);
	}
});

app.get('/images/:name', requireToken, async (req, res, next) => {
	try {
		const name = req.params.name;
		if (!isImageName(name)) return res.status(400).json({ error: 'érvénytelen képnév' });

		let data;
		try {
			data = await fs.readFile(imageFile(name));
		} catch (err) {
			if (err.code === 'ENOENT') return res.status(404).json({ error: 'nincs ilyen kép' });
			throw err;
		}

		res.set('cache-control', 'public, max-age=3600');
		res.type(mimeForImage(name));
		res.send(data);
	} catch (err) {
		next(err);
	}
});

app.put('/images/:name', requireToken, imageBody, async (req, res, next) => {
	try {
		const name = req.params.name;
		if (!isImageName(name)) return res.status(400).json({ error: 'érvénytelen képnév' });

		const data = Buffer.isBuffer(req.body) ? req.body : null;
		if (!data || data.length === 0) {
			return res.status(400).json({ error: 'a kérés törzse a kép legyen (content-type: image/*)' });
		}

		const sniffed = sniffImage(data);
		const declared = canonicalExt(name.slice(name.lastIndexOf('.') + 1));
		if (!sniffed || sniffed !== declared) {
			return res.status(400).json({ error: 'a fájl tartalma nem egyezik a kiterjesztéssel' });
		}

		await writeImage(name, data);
		res.status(201).json({ name, size: data.length });
	} catch (err) {
		next(err);
	}
});

app.delete('/images/:name', requireToken, async (req, res, next) => {
	try {
		const name = req.params.name;
		if (!isImageName(name)) return res.status(400).json({ error: 'érvénytelen képnév' });

		let removed = 0;
		try {
			await fs.unlink(imageFile(name));
			removed = 1;
		} catch (err) {
			if (err.code !== 'ENOENT') throw err;
		}

		res.json({ removed });
	} catch (err) {
		next(err);
	}
});

app.use((err, _req, res, _next) => {
	if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'túl nagy kérés' });
	if (err instanceof SyntaxError) return res.status(400).json({ error: 'hibás JSON' });
	console.error(err);
	res.status(500).json({ error: 'szerverhiba' });
});

await fs.mkdir(POSTS_DIR, { recursive: true });
await fs.mkdir(IMAGES_DIR, { recursive: true });
const server = app.listen(PORT, '0.0.0.0', () => {
	console.log(`API fut a :${PORT} porton, tároló: ${POSTS_DIR}`);
});

for (const signal of ['SIGTERM', 'SIGINT']) {
	process.on(signal, () => server.close(() => process.exit(0)));
}
