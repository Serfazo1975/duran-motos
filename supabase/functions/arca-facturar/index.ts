// DURAN MOTOS: facturación electrónica ARCA (WSAA + WSFEv1).
// El certificado y la clave privada viven SOLO como secretos de Supabase:
//   ARCA_CUIT, ARCA_ENV (homo|prod), ARCA_CERT, ARCA_KEY, ARCA_PTO_VTA
// El navegador llama a esta función con la sesión del usuario; nunca ve la clave.
import forge from "npm:node-forge@1.3.1";
import { createClient } from "npm:@supabase/supabase-js@2";

const ENV = (Deno.env.get("ARCA_ENV") || "homo").toLowerCase() === "prod" ? "prod" : "homo";
const URLS = {
  homo: {
    wsaa: "https://wsaahomo.afip.gov.ar/ws/services/LoginCms",
    wsfe: "https://wswhomo.afip.gov.ar/wsfev1/service.asmx",
  },
  prod: {
    wsaa: "https://wsaa.afip.gov.ar/ws/services/LoginCms",
    wsfe: "https://servicios1.afip.gov.ar/wsfev1/service.asmx",
  },
}[ENV];
const WSAA_URL = Deno.env.get("ARCA_WSAA_URL") || URLS.wsaa;
const WSFE_URL = Deno.env.get("ARCA_WSFE_URL") || URLS.wsfe;
const CUIT = (Deno.env.get("ARCA_CUIT") || "").replace(/\D/g, "");
const PTO_VTA = parseInt(Deno.env.get("ARCA_PTO_VTA") || "1", 10);

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});

// ---------- utilidades XML ----------
const esc = (s: unknown) =>
  String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const unesc = (s: string) =>
  s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
const tag = (xml: string, name: string) => {
  const m = xml.match(new RegExp(`<(?:\\w+:)?${name}[^>]*>([\\s\\S]*?)</(?:\\w+:)?${name}>`));
  return m ? m[1] : null;
};
const tagsAll = (xml: string, name: string) =>
  [...xml.matchAll(new RegExp(`<(?:\\w+:)?${name}[^>]*>([\\s\\S]*?)</(?:\\w+:)?${name}>`, "g"))].map((m) => m[1]);
const pem = (s: string) => s.replace(/\\n/g, "\n").trim();

// ---------- WSAA: ticket de acceso (se reutiliza hasta que vence, ~12 h) ----------
async function getTA(): Promise<{ token: string; sign: string }> {
  const { data } = await admin.from("dm_arca_ta").select("*").eq("env", ENV).maybeSingle();
  if (data && new Date(data.expires_at).getTime() - Date.now() > 10 * 60 * 1000) {
    return { token: data.token, sign: data.sign };
  }
  const certPem = Deno.env.get("ARCA_CERT");
  const keyPem = Deno.env.get("ARCA_KEY");
  if (!certPem || !keyPem || !CUIT) throw new Error("Faltan secretos ARCA_CERT / ARCA_KEY / ARCA_CUIT en Supabase");

  const now = Date.now();
  const iso = (t: number) => new Date(t).toISOString().replace(/\.\d{3}Z$/, "Z");
  const tra =
    `<?xml version="1.0" encoding="UTF-8"?><loginTicketRequest version="1.0"><header>` +
    `<uniqueId>${Math.floor(now / 1000)}</uniqueId><generationTime>${iso(now - 10 * 60000)}</generationTime>` +
    `<expirationTime>${iso(now + 10 * 60000)}</expirationTime></header><service>wsfe</service></loginTicketRequest>`;

  const cert = forge.pki.certificateFromPem(pem(certPem));
  const key = forge.pki.privateKeyFromPem(pem(keyPem));
  const p7 = forge.pkcs7.createSignedData();
  p7.content = forge.util.createBuffer(tra, "utf8");
  p7.addCertificate(cert);
  p7.addSigner({
    key,
    certificate: cert,
    digestAlgorithm: forge.pki.oids.sha256,
    authenticatedAttributes: [
      { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
      { type: forge.pki.oids.messageDigest },
      { type: forge.pki.oids.signingTime, value: new Date() as unknown as string },
    ],
  });
  p7.sign();
  const cms = forge.util.encode64(forge.asn1.toDer(p7.toAsn1()).getBytes());

  const env =
    `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsaa="http://wsaa.view.sua.dvadac.desein.afip.gov">` +
    `<soapenv:Header/><soapenv:Body><wsaa:loginCms><wsaa:in0>${cms}</wsaa:in0></wsaa:loginCms></soapenv:Body></soapenv:Envelope>`;
  const res = await fetch(WSAA_URL, {
    method: "POST",
    headers: { "Content-Type": "text/xml; charset=utf-8", SOAPAction: '""' },
    body: env,
  });
  const txt = await res.text();
  const ret = tag(txt, "loginCmsReturn");
  if (!ret) throw new Error("WSAA: " + (tag(txt, "faultstring") || txt.slice(0, 300)));
  const ta = unesc(ret);
  const token = tag(ta, "token")!, sign = tag(ta, "sign")!, exp = tag(ta, "expirationTime")!;
  await admin.from("dm_arca_ta").upsert({ env: ENV, token, sign, expires_at: exp, updated_at: new Date().toISOString() });
  return { token, sign };
}

// ---------- WSFEv1 ----------
async function wsfe(method: string, inner: string, withAuth = true): Promise<string> {
  let auth = "";
  if (withAuth) {
    const { token, sign } = await getTA();
    auth = `<ar:Auth><ar:Token>${token}</ar:Token><ar:Sign>${sign}</ar:Sign><ar:Cuit>${CUIT}</ar:Cuit></ar:Auth>`;
  }
  const body =
    `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">` +
    `<soapenv:Header/><soapenv:Body><ar:${method}>${auth}${inner}</ar:${method}></soapenv:Body></soapenv:Envelope>`;
  const res = await fetch(WSFE_URL, {
    method: "POST",
    headers: { "Content-Type": "text/xml; charset=utf-8", SOAPAction: `"http://ar.gov.afip.dif.FEV1/${method}"` },
    body,
  });
  const txt = await res.text();
  const fault = tag(txt, "faultstring");
  if (fault) throw new Error("WSFE: " + fault);
  return txt;
}

function wsErrors(xml: string): string[] {
  const out: string[] = [];
  for (const block of ["Errors", "Observaciones"]) {
    const b = tag(xml, block);
    if (!b) continue;
    const codes = tagsAll(b, "Code"), msgs = tagsAll(b, "Msg");
    codes.forEach((c, i) => out.push(`${c}: ${unesc(msgs[i] || "")}`));
  }
  return out;
}

async function ultimoAutorizado(cbteTipo: number, ptoVta = PTO_VTA): Promise<number> {
  const xml = await wsfe("FECompUltimoAutorizado", `<ar:PtoVta>${ptoVta}</ar:PtoVta><ar:CbteTipo>${cbteTipo}</ar:CbteTipo>`);
  const errs = wsErrors(xml);
  const nro = tag(xml, "CbteNro");
  if (nro === null) throw new Error(errs.join(" | ") || "No se pudo leer el último comprobante");
  return parseInt(nro, 10);
}

// Condición frente al IVA del receptor (RG 5616) a partir del texto que usa el sistema
function condIvaId(cond: string | undefined): number {
  const c = (cond || "").toLowerCase();
  if (c.includes("responsable")) return 1;
  if (c.includes("exento")) return 4;
  if (c.includes("monotrib")) return 6;
  if (c.includes("no alcanzado")) return 15;
  return 5; // Consumidor Final
}
const r2 = (n: number) => Math.round(n * 100) / 100;
const hoy = () => {
  const d = new Date(Date.now() - 3 * 3600 * 1000); // hora Argentina
  return d.toISOString().slice(0, 10).replace(/-/g, "");
};

async function facturar(p: any, userEmail: string | null) {
  const saleId = p.saleId ? String(p.saleId) : null;
  if (saleId) {
    const { data: prev } = await admin.from("dm_arca_comprobantes").select("*").eq("env", ENV).eq("sale_id", saleId).maybeSingle();
    if (prev) return { ok: true, repetido: true, comprobante: prev };
  }

  const cbteTipo = parseInt(p.cbteTipo, 10); // 1=A, 6=B, 11=C, 3/8/13 = notas de crédito
  if (![1, 6, 11, 3, 8, 13].includes(cbteTipo)) throw new Error("Tipo de comprobante no soportado");
  const ptoVta = PTO_VTA;
  const total = r2(Number(p.total));
  if (!(total > 0)) throw new Error("Importe inválido");
  const esC = [11, 13].includes(cbteTipo);
  const neto = esC ? total : r2(total / 1.21);
  const iva = esC ? 0 : r2(total - neto);
  const docTipo = parseInt(p.docTipo ?? 99, 10); // 80=CUIT, 96=DNI, 99=sin identificar
  const docNro = String(p.docNro ?? "0").replace(/\D/g, "") || "0";
  const condIva = p.condIvaReceptorId ? parseInt(p.condIvaReceptorId, 10) : condIvaId(p.condicionCliente);
  const concepto = parseInt(p.concepto ?? 1, 10); // 1=productos, 2=servicios, 3=ambos
  const fch = hoy();

  const nro = (await ultimoAutorizado(cbteTipo, ptoVta)) + 1;
  const servicio = concepto !== 1
    ? `<ar:FchServDesde>${fch}</ar:FchServDesde><ar:FchServHasta>${fch}</ar:FchServHasta><ar:FchVtoPago>${fch}</ar:FchVtoPago>`
    : "";
  const ivaXml = esC ? "" :
    `<ar:Iva><ar:AlicIva><ar:Id>5</ar:Id><ar:BaseImp>${neto.toFixed(2)}</ar:BaseImp><ar:Importe>${iva.toFixed(2)}</ar:Importe></ar:AlicIva></ar:Iva>`;
  const asoc = p.cbteAsoc
    ? `<ar:CbtesAsoc><ar:CbteAsoc><ar:Tipo>${parseInt(p.cbteAsoc.tipo, 10)}</ar:Tipo><ar:PtoVta>${parseInt(p.cbteAsoc.ptoVta, 10)}</ar:PtoVta><ar:Nro>${parseInt(p.cbteAsoc.nro, 10)}</ar:Nro><ar:Cuit>${CUIT}</ar:Cuit><ar:CbteFch>${esc(p.cbteAsoc.fecha || fch)}</ar:CbteFch></ar:CbteAsoc></ar:CbtesAsoc>`
    : "";

  const inner =
    `<ar:FeCAEReq><ar:FeCabReq><ar:CantReg>1</ar:CantReg><ar:PtoVta>${ptoVta}</ar:PtoVta><ar:CbteTipo>${cbteTipo}</ar:CbteTipo></ar:FeCabReq>` +
    `<ar:FeDetReq><ar:FECAEDetRequest>` +
    `<ar:Concepto>${concepto}</ar:Concepto><ar:DocTipo>${docTipo}</ar:DocTipo><ar:DocNro>${docNro}</ar:DocNro>` +
    `<ar:CbteDesde>${nro}</ar:CbteDesde><ar:CbteHasta>${nro}</ar:CbteHasta><ar:CbteFch>${fch}</ar:CbteFch>` +
    `<ar:ImpTotal>${total.toFixed(2)}</ar:ImpTotal><ar:ImpTotConc>0</ar:ImpTotConc><ar:ImpNeto>${neto.toFixed(2)}</ar:ImpNeto>` +
    `<ar:ImpOpEx>0</ar:ImpOpEx><ar:ImpTrib>0</ar:ImpTrib><ar:ImpIVA>${iva.toFixed(2)}</ar:ImpIVA>` +
    servicio + `<ar:MonId>PES</ar:MonId><ar:MonCotiz>1</ar:MonCotiz>` +
    `<ar:CondicionIVAReceptorId>${condIva}</ar:CondicionIVAReceptorId>` +
    asoc + ivaXml +
    `</ar:FECAEDetRequest></ar:FeDetReq></ar:FeCAEReq>`;

  const xml = await wsfe("FECAESolicitar", inner);
  const resultado = tag(xml, "Resultado");
  const cae = tag(xml, "CAE");
  const caeVto = tag(xml, "CAEFchVto");
  const errs = wsErrors(xml);
  if (resultado !== "A" || !cae) {
    return { ok: false, resultado, errores: errs.length ? errs : ["ARCA rechazó el comprobante"] };
  }

  const qrData = {
    ver: 1, fecha: `${fch.slice(0, 4)}-${fch.slice(4, 6)}-${fch.slice(6, 8)}`, cuit: Number(CUIT), ptoVta,
    tipoCmp: cbteTipo, nroCmp: nro, importe: total, moneda: "PES", ctz: 1,
    tipoDocRec: docTipo, nroDocRec: Number(docNro), tipoCodAut: "E", codAut: Number(cae),
  };
  const qrUrl = "https://www.afip.gob.ar/fe/qr/?p=" + btoa(JSON.stringify(qrData));

  const row = {
    env: ENV, sale_id: saleId, cbte_tipo: cbteTipo, pto_vta: ptoVta, cbte_nro: nro, cbte_fch: fch,
    doc_tipo: docTipo, doc_nro: docNro, cond_iva_receptor: condIva, imp_total: total, imp_neto: neto, imp_iva: iva,
    cae, cae_vto: caeVto, user_email: userEmail,
    data: { qrUrl, observaciones: errs, cliente: p.cliente || null, items: p.items || null },
  };
  const { data: saved, error } = await admin.from("dm_arca_comprobantes").insert(row).select().single();
  if (error) console.error("No se pudo guardar el comprobante", error);
  try {
    await admin.rpc("dm_write_log", {
      p_category: "facturacion", p_type: "arca_cae", p_product_id: null, p_code: null,
      p_name: `Cbte ${cbteTipo} ${String(ptoVta).padStart(5, "0")}-${String(nro).padStart(8, "0")}`,
      p_qty: 0, p_stock_after: null, p_detail: `CAE ${cae} total ${total} (${ENV})`,
    });
  } catch (_) { /* el log es opcional */ }
  return { ok: true, comprobante: saved || row };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    // Solo usuarios con sesión del sistema
    const authHeader = req.headers.get("Authorization") || "";
    const { data: u } = await admin.auth.getUser(authHeader.replace(/^Bearer\s+/i, ""));
    if (!u?.user) return json({ ok: false, errores: ["Iniciá sesión en el sistema para facturar"] }, 401);

    const p = await req.json().catch(() => ({}));
    const action = p.action || "facturar";

    if (action === "estado") {
      const dummy = await wsfe("FEDummy", "", false);
      return json({
        ok: true, env: ENV, cuit: CUIT, ptoVta: PTO_VTA,
        configurado: Boolean(Deno.env.get("ARCA_CERT") && Deno.env.get("ARCA_KEY") && CUIT),
        servidores: { app: tag(dummy, "AppServer"), db: tag(dummy, "DbServer"), auth: tag(dummy, "AuthServer") },
      });
    }
    if (action === "prueba") {
      // Solo homologación: factura B a consumidor final por $121, para verificar todo el circuito
      if (ENV !== "homo") return json({ ok: false, errores: ["La factura de prueba solo funciona en homologación"] }, 400);
      return json(await facturar({ cbteTipo: 6, total: 121, docTipo: 99, docNro: "0", condicionCliente: "Consumidor Final" }, u.user.email ?? null));
    }
    if (action === "ultimo") {
      return json({ ok: true, env: ENV, ptoVta: PTO_VTA, ultimo: await ultimoAutorizado(parseInt(p.cbteTipo, 10)) });
    }
    if (action === "facturar") return json(await facturar(p, u.user.email ?? null));
    return json({ ok: false, errores: ["Acción desconocida"] }, 400);
  } catch (e) {
    return json({ ok: false, errores: [String((e as Error).message || e)] }, 500);
  }
});
