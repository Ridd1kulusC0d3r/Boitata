// node testes/testes.mjs  ·  confere se o JavaScript faz a mesma conta que o treino em Python
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { Modelo, Tokenizador, abrirPesos, chances, classificar, sortear } from '../js/modelo.js';

const ler = (f) => readFileSync(new URL(f, import.meta.url));
const info = JSON.parse(ler('../modelo/modelo.json')), ref = JSON.parse(ler('./referencia.json')), bin = ler('../modelo/modelo.bin');
const tok = new Tokenizador(info.vocab, info.fusoes);
const modelo = new Modelo(info.config, abrirPesos(info.mapa, bin.buffer.slice(bin.byteOffset, bin.byteOffset + bin.byteLength)));

// 1. o tokenizador devolve as mesmas fichas do Python e reconstrói o texto
assert.deepEqual(tok.codificar(ref.frase), ref.ids);
for (const f of ['ACTOR used cmd.exe /c whoami', 'C:\\Windows\\System32\\rundll32.exe\nT1059.001', ' 2024']) assert.equal(tok.decodificar(tok.codificar(f)), f);

// 2. as notas da próxima ficha batem com as do JAX
let r; for (const id of ref.ids) r = modelo.passo(id);
let pior = 0; ref.notas.forEach((n, i) => { pior = Math.max(pior, Math.abs(n - r.notas[i])); });
assert.ok(pior < 5e-5, 'diferença nas notas ' + pior);

// 3. as notas de técnica batem também
const { notas: c, surpresa } = classificar(modelo, ref.ids);
let piorc = 0; ref.cls.forEach((n, i) => { piorc = Math.max(piorc, Math.abs(n - c[i])); });
assert.ok(piorc < 5e-5, 'diferença na classificação ' + piorc);
assert.ok(Math.abs(surpresa - ref.surpresa) < 1e-4, 'surpresa ' + surpresa + ' vs ' + ref.surpresa);

// 4. atenção e chances somam 1
modelo.reiniciar(); for (const id of ref.ids) r = modelo.passo(id);
for (const camada of r.atencao) for (const cabeca of camada) assert.ok(Math.abs(cabeca.reduce((a, b) => a + b, 0) - 1) < 1e-4);
assert.ok(Math.abs(chances(r.notas, 0.8).reduce((a, b) => a + b, 0) - 1) < 1e-3);

// 5. com o mesmo sorteio, o texto sai igual
const conto = (semente) => { let s = semente; const acaso = () => (s = (s * 16807) % 2147483647) / 2147483647; modelo.reiniciar(); let q; for (const id of ref.ids) q = modelo.passo(id); const out = []; for (let i = 0; i < 20; i++) { const f = sortear(chances(q.notas, 0.8), 0.92, acaso); out.push(f); q = modelo.passo(f); } return tok.decodificar(out); };
assert.equal(conto(42), conto(42));

const p = chances(c); let m = 0; for (let i = 1; i < p.length; i++) if (p[i] > p[m]) m = i;
console.log(`ok · diferença para o JAX: notas ${pior.toExponential(1)}, técnicas ${piorc.toExponential(1)} · "${ref.frase.slice(0, 50)}…" -> ${info.classes[m]} ${info.tecnicas[info.classes[m]].nome} (${(p[m] * 100).toFixed(0)}%)`);
