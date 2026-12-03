// SESTAH · API de almacenamiento compartido (Netlify Functions + Netlify Blobs)
// Perfiles de acceso:
//   admin       -> variable de entorno SESTAH_CLAVE_ADMIN (todo, incluida la configuración)
//   supervisor  -> variable de entorno SESTAH_CLAVE (captura, validación y seguimiento en todos los hospitales)
//   monitor     -> clave generada en Administración (consulta y descarga de informes; sin ediciones)
//   enfermeria  -> clave generada por hospital (consulta y captura solo de su hospital; no evalúa solicitudes fuera de CPM)
//   sup_enf     -> Supervisor regional de enfermería: clave por región (consulta y captura en los hospitales de su región)
//   sup_med     -> Supervisor de atención médica: clave por región (consulta y captura en los hospitales de su región)
// Clave única de administración: al generarla desde la plataforma se guarda su huella en "seguridad/admin" y
// SESTAH_CLAVE_ADMIN deja de funcionar. Recuperación: SESTAH_RESTABLECER_ADMIN=si reactiva la variable de entorno.
// Las claves generadas se guardan únicamente como huella SHA-256 en "seguridad/accesos".
import { getStore } from "@netlify/blobs";

const COLS = ["cuestionarios", "alertas", "perfiles", "config", "solicitudes"];
const HOSP_COLS = ["cuestionarios", "alertas", "solicitudes"];
const ID_OK = /^[A-Za-z0-9_.:@+\-]{1,200}$/;
const ACC = "seguridad/accesos";
const ADM_DOC = "seguridad/admin";
const ROLES_GEN = ["monitor", "enfermeria", "sup_enf", "sup_med"];
const ROLES_REG = ["sup_enf", "sup_med"];
// Hospitales por región operativa (CLUES)
const REGION_CLUES = {
  1: ["YNIMB000036", "YNIMB000350"], // Región 1 Mérida
  2: ["YNIMB000782"],                // Región 2 Tizimín
  3: ["YNIMB001284"],                // Región 3 Ticul
  4: ["YNIMB001255"],                // Región 4 Valladolid
  5: ["YNIMB000024", "YNIMB001272"], // Región 5 Tekax
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
const sha = async (t) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t))).toString("hex");

export default async (req) => {
  const KEY = (process.env.SESTAH_CLAVE || "").trim();
  const ADM = (process.env.SESTAH_CLAVE_ADMIN || "").trim();
  const url = new URL(req.url);
  const path = url.pathname;
  const store = getStore({ name: "sestah", consistency: "strong" });

  // Diagnóstico sin clave: solo informa si la configuración está completa, nunca los valores.
  if (path === "/api/estado") {
    let almacenamiento = "ok";
    try { await store.list({ prefix: "config/" }); } catch (e) { almacenamiento = "error: " + String((e && e.message) || e).slice(0, 200); }
    let claveUnica = false;
    try { claveUnica = !!(await store.get(ADM_DOC, { type: "json" })); } catch (e) {}
    return json({ funcion: true, claveSupervision: !!KEY, claveAdministracion: !!ADM || claveUnica, claveAdministracionUnica: claveUnica, almacenamiento });
  }
  if (!KEY) return json({ error: "El servidor no tiene configuradas las claves de acceso (SESTAH_CLAVE y SESTAH_CLAVE_ADMIN)." }, 500);

  try {
    // ---- Identificación del perfil ----
    const k = (req.headers.get("x-sestah-clave") || "").trim();
    let rol = null, rolClues = null, rolRegion = null;
    const admDoc = await store.get(ADM_DOC, { type: "json" });
    const envAdmValida = !!ADM && (!admDoc || (process.env.SESTAH_RESTABLECER_ADMIN || "").trim().toLowerCase() === "si");
    const h = k ? await sha(k) : "";
    if (k && admDoc && h === admDoc.hash) rol = "admin";
    else if (k && envAdmValida && k === ADM) rol = "admin";
    else if (k && k === KEY) rol = "supervisor";
    else if (k.length >= 10) {
      const acc = (await store.get(ACC, { type: "json" })) || { items: [] };
      const a = acc.items.find((x) => x.hash === h && !x.revocada);
      if (a) { rol = a.rol; rolClues = a.clues || null; rolRegion = a.region || null; }
    }
    if (!rol) return json({ error: "Clave de acceso inválida." }, 401);
    const isAdmin = rol === "admin";
    // Alcance de hospitales del perfil (null = todos)
    const alcance = rol === "enfermeria" ? [rolClues] : ROLES_REG.includes(rol) ? (REGION_CLUES[rolRegion] || []) : null;
    const enAlcance = (c) => !alcance || alcance.includes(c);

    // ---- Lectura de datos ----
    if (req.method === "GET" && path === "/api/data") {
      const sinCatalogo = url.searchParams.get("catalogo") === "0";
      const out = { admin: isAdmin, rol, clues: rolClues, region: rolRegion, alcance };
      for (const c of COLS) {
        out[c] = {};
        let { blobs } = await store.list({ prefix: c + "/" });
        if (sinCatalogo && c === "config") blobs = blobs.filter((b) => b.key !== "config/catalogo");
        const vals = await Promise.all(blobs.map((b) => store.get(b.key, { type: "json" })));
        blobs.forEach((b, i) => {
          const v = vals[i];
          if (!v) return;
          if (alcance && HOSP_COLS.includes(c) && !enAlcance(v.clues)) return;
          out[c][b.key.slice(c.length + 1)] = v;
        });
      }
      return json(out);
    }

    // ---- Escritura de un documento ----
    if (req.method === "PUT" && path === "/api/doc") {
      const body = await req.json().catch(() => null);
      const { col, id, data } = body || {};
      if (!COLS.includes(col) || typeof id !== "string" || !ID_OK.test(id) || !data || typeof data !== "object" || Array.isArray(data))
        return json({ error: "Solicitud inválida." }, 400);
      if (rol === "monitor" && col !== "perfiles") return json({ error: "El perfil de Monitor estatal es de solo consulta." }, 403);
      if (col === "config" && !isAdmin) return json({ error: "Solo la administración puede modificar la configuración." }, 403);
      if (alcance && HOSP_COLS.includes(col)) {
        const ambito = rol === "enfermeria" ? "su hospital" : "los hospitales de su región";
        if (!enAlcance(data.clues)) return json({ error: "Solo puede registrar información de " + ambito + "." }, 403);
        const prev = await store.get(col + "/" + id, { type: "json" });
        if (prev && !enAlcance(prev.clues)) return json({ error: "Solo puede modificar información de " + ambito + "." }, 403);
        if (col === "solicitudes" && JSON.stringify((prev && prev.evaluacion) || null) !== JSON.stringify(data.evaluacion || null))
          return json({ error: "La evaluación de solicitudes fuera del CPM corresponde a la Coordinación Estatal." }, 403);
      }
      const limite = col === "config" && id === "catalogo" ? 4000000 : 300000;
      if (JSON.stringify(data).length > limite) return json({ error: "Documento demasiado grande." }, 413);
      await store.setJSON(col + "/" + id, data);
      return json({ ok: true });
    }

    // ---- Reinicio de datos (solo administración) ----
    if (req.method === "POST" && path === "/api/reset") {
      if (!isAdmin) return json({ error: "Solo la administración puede reiniciar los datos." }, 403);
      const body = await req.json().catch(() => ({}));
      if (body.confirmacion !== "BORRAR") return json({ error: "Falta la confirmación BORRAR." }, 400);
      const cols = ["cuestionarios", "alertas", "solicitudes"];
      if (body.perfiles) cols.push("perfiles");
      let eliminados = 0;
      for (const c of cols) {
        const { blobs } = await store.list({ prefix: c + "/" });
        for (const b of blobs) { await store.delete(b.key); eliminados++; }
      }
      console.log("SESTAH reinicio de datos", cols.join(","), eliminados);
      return json({ ok: true, eliminados, colecciones: cols });
    }

    // ---- Claves de Monitor estatal y Jefatura de enfermería (solo administración) ----
    if (path === "/api/accesos") {
      if (!isAdmin) return json({ error: "Solo la administración gestiona las claves de acceso." }, 403);
      const acc = (await store.get(ACC, { type: "json" })) || { items: [] };
      if (req.method === "GET") return json({ items: acc.items.map(({ hash, ...x }) => x) });
      if (req.method === "POST") {
        const b = await req.json().catch(() => ({}));
        if (b.accion === "crear") {
          if (!ROLES_GEN.includes(b.rol)) return json({ error: "Perfil inválido." }, 400);
          if (b.rol === "enfermeria" && !(typeof b.clues === "string" && /^[A-Z]{5}\d{6}$/.test(b.clues))) return json({ error: "Indique la CLUES del hospital." }, 400);
          const region = ROLES_REG.includes(b.rol) ? Number(b.region) : null;
          if (ROLES_REG.includes(b.rol) && !REGION_CLUES[region]) return json({ error: "Indique la región operativa (1 a 5)." }, 400);
          const clave = String(b.clave || "").trim();
          if (clave.length < 12) return json({ error: "La clave debe tener al menos 12 caracteres." }, 400);
          if (clave === KEY || clave === ADM || (admDoc && (await sha(clave)) === admDoc.hash)) return json({ error: "La clave no puede coincidir con las de administración o supervisión." }, 400);
          const h = await sha(clave);
          if (acc.items.some((x) => x.hash === h)) return json({ error: "Esa clave ya existe; genere otra." }, 409);
          const clues = b.rol === "enfermeria" ? b.clues : null;
          const ahora = new Date().toISOString();
          acc.items.forEach((x) => { if (!x.revocada && x.rol === b.rol && (x.clues || null) === clues && (x.region || null) === region) { x.revocada = true; x.revocadaFecha = ahora; } });
          const id = "acc-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
          acc.items.push({ id, rol: b.rol, clues, region, hash: h, creado: ahora, revocada: false });
          await store.setJSON(ACC, acc);
          return json({ ok: true, id });
        }
        if (b.accion === "revocar") {
          const a = acc.items.find((x) => x.id === b.id);
          if (!a) return json({ error: "Clave no encontrada." }, 404);
          a.revocada = true; a.revocadaFecha = new Date().toISOString();
          await store.setJSON(ACC, acc);
          return json({ ok: true });
        }
        return json({ error: "Acción inválida." }, 400);
      }
    }

    // ---- Respaldo y depuración por fecha de corte (solo administración) ----
    // Conserva lo capturado a partir de la fecha de corte; lo anterior se guarda primero en "respaldos/…" y después se elimina.
    if (path === "/api/depurar") {
      if (!isAdmin) return json({ error: "Solo la administración puede depurar datos." }, 403);
      const b = req.method === "POST" ? await req.json().catch(() => ({})) : { corte: url.searchParams.get("corte") };
      const corte = String(b.corte || "");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(corte)) return json({ error: "Fecha de corte inválida (AAAA-MM-DD)." }, 400);
      const fechaDe = (v) => String((v && (v.fecha || v.creado)) || "").slice(0, 10);
      const cols = ["cuestionarios", "alertas", "solicitudes"];
      const viejos = {}, conteo = {}, conserva = {};
      for (const c of cols) {
        viejos[c] = {}; conteo[c] = 0; conserva[c] = 0;
        const { blobs } = await store.list({ prefix: c + "/" });
        for (let i = 0; i < blobs.length; i += 40) {
          const lote = blobs.slice(i, i + 40);
          const vals = await Promise.all(lote.map((x) => store.get(x.key, { type: "json" })));
          lote.forEach((x, j) => {
            const f = fechaDe(vals[j]);
            if (vals[j] && f && f < corte) { viejos[c][x.key.slice(c.length + 1)] = vals[j]; conteo[c]++; }
            else conserva[c]++;
          });
        }
      }
      if (req.method === "GET") return json({ simulacion: true, corte, eliminar: conteo, conservar: conserva });
      if (req.method === "POST") {
        if (b.confirmacion !== "DEPURAR") return json({ error: "Falta la confirmación DEPURAR." }, 400);
        const ahora = new Date().toISOString();
        const rkey = "respaldos/" + ahora.replace(/[:.]/g, "-") + "_antes-de-" + corte;
        await store.setJSON(rkey, { tipo: "depuracion", corte, fecha: ahora, conteo, datos: viejos });
        let eliminados = 0;
        for (const c of cols) {
          const ids = Object.keys(viejos[c]);
          for (let i = 0; i < ids.length; i += 40) {
            await Promise.all(ids.slice(i, i + 40).map((id) => store.delete(c + "/" + id)));
            eliminados += Math.min(40, ids.length - i);
          }
        }
        console.log("SESTAH depuración", corte, JSON.stringify(conteo));
        return json({ ok: true, corte, eliminados: conteo, conservados: conserva, respaldo: rkey });
      }
    }
    if (path === "/api/respaldos") {
      if (!isAdmin) return json({ error: "Solo la administración consulta los respaldos." }, 403);
      const k2 = url.searchParams.get("clave");
      if (k2) {
        if (!/^respaldos\/[A-Za-z0-9_.\-]+$/.test(k2)) return json({ error: "Respaldo inválido." }, 400);
        const v = await store.get(k2, { type: "json" });
        return v ? json(v) : json({ error: "Respaldo no encontrado." }, 404);
      }
      const { blobs } = await store.list({ prefix: "respaldos/" });
      return json({ items: blobs.map((x) => x.key).sort().reverse() });
    }

    // ---- Clave única de administración ----
    if (path === "/api/admin-clave") {
      if (!isAdmin) return json({ error: "Solo la administración puede cambiar su clave." }, 403);
      if (req.method === "GET") return json({ unica: !!admDoc, creada: admDoc ? admDoc.creada : null, recuperacionActiva: !!admDoc && envAdmValida });
      if (req.method === "POST") {
        const b = await req.json().catch(() => ({}));
        const clave = String(b.clave || "").trim();
        if (clave.length < 20) return json({ error: "La clave de administración debe tener al menos 20 caracteres." }, 400);
        if (clave === KEY || clave === ADM) return json({ error: "La clave no puede coincidir con las variables de entorno." }, 400);
        const hc = await sha(clave);
        const acc = (await store.get(ACC, { type: "json" })) || { items: [] };
        if (acc.items.some((x) => x.hash === hc)) return json({ error: "Esa clave ya existe; genere otra." }, 409);
        await store.setJSON(ADM_DOC, { hash: hc, creada: new Date().toISOString() });
        console.log("SESTAH clave única de administración actualizada");
        return json({ ok: true });
      }
    }

    return json({ error: "Ruta no encontrada." }, 404);
  } catch (e) {
    console.error("SESTAH api error", e);
    return json({ error: "Error del almacenamiento. Revise los registros de la función." }, 500);
  }
};

export const config = { path: ["/api/data", "/api/doc", "/api/estado", "/api/reset", "/api/accesos", "/api/admin-clave", "/api/depurar", "/api/respaldos"] };
