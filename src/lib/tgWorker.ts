// Код Cloudflare Worker для Telegram-прокси. Основа — tg-ws-proxy (Flowseal, MIT):
// https://github.com/Flowseal/tg-ws-proxy/blob/main/docs/RU/CfWorker.md
// Worker принимает WebSocket на /apiws?dst=<IP дата-центра>&dc=<N>.
// mode=ws — Worker сам подключается к kws<N>.web.telegram.org по WebSocket (fetch);
// иначе — TCP к dst через cloudflare:sockets. Отличия от исходного: запись в TCP
// по очереди кусками по 16 КБ, только адреса Telegram (иначе Worker — открытый прокси куда угодно),
// закрытие с причиной и режим dbg=1 — текстовые кадры о каждой записи и о закрытии.
export const TG_WORKER_CODE = String.raw`// digital-bypass: Telegram через свой Worker. Основа — tg-ws-proxy (Flowseal, MIT).
import { connect } from "cloudflare:sockets";

// Только дата-центры Telegram: иначе Worker — открытый прокси куда угодно.
const TG_NETS = [
	["149.154.160.0", 20], ["91.108.4.0", 22], ["91.108.8.0", 22], ["91.108.12.0", 22],
	["91.108.16.0", 22], ["91.108.20.0", 22], ["91.108.56.0", 22], ["91.105.192.0", 23],
	["95.161.64.0", 20], ["185.76.151.0", 24],
];

function ip4(s) {
	const p = s.split(".");
	if (p.length !== 4) return null;
	let n = 0;
	for (const x of p) {
		if (!/^\d{1,3}$/.test(x) || +x > 255) return null;
		n = n * 256 + +x;
	}
	return n;
}

function allowed(dst) {
	const n = ip4(dst || "");
	return n !== null && TG_NETS.some(([net, bits]) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(ip4(net) / 2 ** (32 - bits)));
}

const size = (d) => (typeof d === "string" ? d.length : d.byteLength);

export default {
	async fetch(request, env, ctx) {
		if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
			return new Response("Expected websocket", { status: 426 });
		}
		const url = new URL(request.url);
		if (url.pathname !== "/apiws") {
			return new Response("Not found", { status: 404 });
		}
		const q = url.searchParams;
		const dbg = q.get("dbg") === "1";
		const dc = Number(q.get("dc"));

		// Режим WebSocket: веб-вход Telegram, без TCP-сокетов Worker'а.
		let up = null;
		if (q.get("mode") === "ws") {
			if (![1, 2, 3, 4, 5].includes(dc)) {
				return new Response("Bad dc", { status: 400 });
			}
			const host = "kws" + dc + (q.get("media") === "1" ? "-1" : "") + ".web.telegram.org";
			let resp;
			try {
				resp = await fetch("https://" + host + "/apiws", {
					headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "binary", Origin: "https://web.telegram.org" },
				});
			} catch (e) {
				return new Response("upstream: " + e, { status: 502 });
			}
			up = resp.webSocket;
			if (!up) {
				return new Response("upstream HTTP " + resp.status, { status: 502 });
			}
			up.accept();
		} else if (!allowed(q.get("dst"))) {
			return new Response("Forbidden", { status: 403 });
		}

		const pair = new WebSocketPair();
		const client = pair[0];
		const server = pair[1];
		server.accept();

		let closed = false;
		let socket = null;
		const note = (s) => {
			if (dbg) {
				try { server.send(s); } catch {}
			}
		};
		const close = (why) => {
			if (closed) return;
			closed = true;
			note("close: " + why);
			try { server.close(1000, String(why).slice(0, 100)); } catch {}
			try { up && up.close(1000); } catch {}
			try { socket && socket.close(); } catch {}
		};
		server.addEventListener("close", () => close("ws closed"));
		server.addEventListener("error", () => close("ws error"));
		let n = 0;

		if (up) {
			server.addEventListener("message", (event) => {
				try {
					up.send(event.data);
					n += 1;
					note("w" + n + " " + size(event.data));
				} catch (e) {
					close("up send: " + e);
				}
			});
			up.addEventListener("message", (event) => {
				try { server.send(event.data); } catch {}
			});
			up.addEventListener("close", (event) => close("up closed " + event.code));
			up.addEventListener("error", () => close("up error"));
			return new Response(null, { status: 101, webSocket: client });
		}

		// Режим TCP. Запись по очереди, writer — на каждую запись (как в edgetunnel).
		socket = connect({ hostname: q.get("dst"), port: 443 });
		let queue = Promise.resolve();
		server.addEventListener("message", (event) => {
			const data = event.data;
			queue = queue
				.then(async () => {
					const bytes = typeof data === "string"
						? new TextEncoder().encode(data)
						: new Uint8Array(data instanceof ArrayBuffer ? data : await data.arrayBuffer());
					// Кусками по 16 КБ: запись 64 КБ и больше разом рвёт сокет.
					const writer = socket.writable.getWriter();
					try {
						for (let i = 0; i < bytes.length; i += 16384) {
							await writer.write(bytes.subarray(i, i + 16384));
						}
					} finally {
						writer.releaseLock();
					}
					n += 1;
					note("w" + n + " " + bytes.length);
				})
				.catch((e) => close("tcp write: " + e));
		});
		const pump = socket.readable
			.pipeTo(new WritableStream({ write(chunk) { server.send(chunk); } }))
			.then(() => close("tcp eof"), (e) => close("tcp read: " + e));
		ctx.waitUntil(pump);

		return new Response(null, { status: 101, webSocket: client });
	},
};
`;
