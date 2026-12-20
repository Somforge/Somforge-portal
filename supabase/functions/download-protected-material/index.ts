import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2.95.0";
import { createSupabaseContext } from "npm:@supabase/server@1";
import { encryptPDF } from "npm:@pdfsmaller/pdf-encrypt@1.2.0";
import "npm:pdf-lib@1.17.1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Expose-Headers": "Content-Disposition, X-Document-Password",
  "Vary": "Origin",
};

function keyFromEnv(jsonName: string, legacyName: string): string {
  const raw = Deno.env.get(jsonName);
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.default === "string") return parsed.default;
      const first = Object.values(parsed).find((v) => typeof v === "string");
      if (typeof first === "string") return first;
    } catch {
      // Fall through to the legacy environment variable.
    }
  }
  return Deno.env.get(legacyName) ?? "";
}

function jsonError(message: string, status: number): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function storagePath(fileUrl: string): string {
  const value = String(fileUrl || "").split("?")[0];
  if (/^https?:\/\//i.test(value)) {
    const parsed = new URL(value);
    if (parsed.hostname !== "dfgaywdtxpajsqitaszy.supabase.co") {
      throw new Error("The material file location is invalid.");
    }
    const match = parsed.pathname.match(/\/storage\/v1\/object\/(?:sign|authenticated|public)\/learning-materials\/(.+)$/);
    if (!match) throw new Error("The material file location is invalid.");
    return decodeURIComponent(match[1]);
  }
  return value.replace(/^\/+/, "");
}

function safeFilename(title: string): string {
  const base = String(title || "SOMFORGE material")
    .replace(/[\\/:*?"<>|]+/g, "-")
    .replace(/\s+/g, " ")
    .trim() || "SOMFORGE material";
  return base.toLowerCase().endsWith(".pdf") ? base : base + ".pdf";
}

async function derivePassword(masterKey: string, identity: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(masterKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(identity)),
  );
  const hex = Array.from(digest.slice(0, 12))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return "SFG-" + hex;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (req.method !== "POST") return jsonError("Method not allowed.", 405);

  try {
    const authorization = req.headers.get("Authorization") || "";
    const token = authorization.replace(/^Bearer\s+/i, "").trim();
    if (!token) return jsonError("Please sign in again to download this material.", 401);

    const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
    const publishableKey = keyFromEnv("SUPABASE_PUBLISHABLE_KEYS", "SUPABASE_ANON_KEY");
    if (!supabaseUrl || !publishableKey) {
      console.error("Required Supabase function environment values are missing.");
      return jsonError("Secure downloads are not configured yet. Please contact the SOMFORGE administrator.", 503);
    }

    // Resolve the signed-in user and obtain Supabase's correctly configured
    // privileged client. This supports both legacy service-role JWTs and the
    // newer sb_secret_* API keys without treating a secret key as a Bearer JWT.
    const { data: supabaseContext, error: contextError } = await createSupabaseContext(req, { auth: "user" });
    if (contextError || !supabaseContext?.userClaims?.id || !supabaseContext.supabaseAdmin) {
      console.error("Supabase request context could not be created:", contextError?.message || "Missing authenticated context");
      return jsonError("Your session is invalid. Please sign in again.", 401);
    }

    const userClient = createClient(supabaseUrl, publishableKey, {
      global: { headers: { Authorization: authorization } },
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: authData, error: authError } = await userClient.auth.getUser(token);
    if (authError || !authData.user) return jsonError("Your session is invalid. Please sign in again.", 401);
    const user = authData.user;

    let body: { material_id?: string };
    try {
      body = await req.json();
    } catch {
      return jsonError("A valid material ID is required.", 400);
    }
    const materialId = String(body.material_id || "");
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(materialId)) {
      return jsonError("A valid material ID is required.", 400);
    }

    const { data: profile, error: profileError } = await userClient
      .from("profiles")
      .select("role, year_level, account_status")
      .eq("id", user.id)
      .single();
    if (profileError || !profile || profile.role !== "student" || profile.account_status !== "approved" || !profile.year_level) {
      return jsonError("Your approved student account is required to download this material.", 403);
    }

    const now = new Date();
    const { data: subscriptions, error: subscriptionError } = await userClient
      .from("subscriptions")
      .select("status, start_date, end_date")
      .eq("student_id", user.id);
    if (subscriptionError) throw subscriptionError;
    const hasActiveSubscription = (subscriptions || []).some((sub) =>
      sub.status === "active" &&
      sub.start_date &&
      sub.end_date &&
      new Date(sub.start_date) <= now &&
      new Date(sub.end_date) > now
    );
    if (!hasActiveSubscription) return jsonError("An active SomForge subscription is required to download course materials.", 403);

    const { data: material, error: materialError } = await userClient
      .from("learning_materials")
      .select("id, title, file_url, year_level, course_id")
      .eq("id", materialId)
      .single();
    if (materialError || !material || !material.file_url) {
      return jsonError("This material is unavailable or you do not have access to it.", 404);
    }
    if (material.year_level !== profile.year_level) {
      return jsonError("This material is not assigned to your academic year.", 403);
    }

    const { data: course, error: courseError } = await userClient
      .from("courses")
      .select("id, year_level")
      .eq("id", material.course_id)
      .single();
    if (courseError || !course || course.year_level !== profile.year_level) {
      return jsonError("This material is not assigned to your academic year.", 403);
    }

    const path = storagePath(material.file_url);

    // Do not rely on the storage object's filename or MIME metadata: some
    // mobile uploads arrive without an extension and with octet-stream MIME.
    // Fetch the object and validate its actual PDF header instead.
    const { data: sourceFile, error: fileError } = await userClient
      .storage.from("learning-materials")
      .download(path);
    if (fileError || !sourceFile) {
      console.error("Source material download failed:", fileError?.message || "No file returned");
      return jsonError("The original document could not be retrieved. Please contact the SOMFORGE administrator.", 404);
    }

    const sourceBytes = new Uint8Array(await sourceFile.arrayBuffer());
    const headerWindow = new TextDecoder("latin1").decode(sourceBytes.subarray(0, 1024));
    if (!headerWindow.includes("%PDF-")) {
      console.error("Stored material is not a valid PDF:", path);
      return jsonError("This file is not a valid PDF document, so password-protected PDF download cannot be prepared.", 415);
    }

    const { data: masterKey, error: keyError } = await supabaseContext.supabaseAdmin
      .rpc("get_somforge_pdf_password_key");
    if (keyError || typeof masterKey !== "string" || masterKey.length < 32) {
      console.error("SomForge PDF password key could not be retrieved:", keyError?.message || "Missing key");
      return jsonError("Secure PDF passwords are not configured. Please contact the SOMFORGE administrator.", 503);
    }

    const userPassword = await derivePassword(masterKey, "somforge-pdf-user:" + user.id);
    const ownerPassword = await derivePassword(masterKey, "somforge-pdf-owner:" + user.id);
    const encryptedBytes = await encryptPDF(sourceBytes, userPassword, {
      ownerPassword,
      algorithm: "AES-256",
      allowPrinting: true,
      allowModifying: false,
      allowCopying: true,
      allowAnnotating: true,
      allowFillingForms: true,
      allowExtraction: true,
      allowAssembly: false,
      allowHighQualityPrint: true,
    });

    const filename = safeFilename(material.title);
    const asciiFilename = filename.normalize("NFKD").replace(/[^\\x20-\\x7E]/g, "_");
    const outputBuffer = encryptedBytes.buffer.slice(
      encryptedBytes.byteOffset,
      encryptedBytes.byteOffset + encryptedBytes.byteLength,
    ) as ArrayBuffer;
    return new Response(outputBuffer, {
      status: 200,
      headers: {
        ...corsHeaders,
        "Content-Type": "application/pdf",
        "Content-Length": String(outputBuffer.byteLength),
        "Content-Disposition": "attachment; filename=\"" + asciiFilename.replace(/"/g, "") + "\"; filename*=UTF-8''" + encodeURIComponent(filename),
        "X-Document-Password": userPassword,
        "Cache-Control": "private, no-store, max-age=0",
        "Pragma": "no-cache",
      },
    });
  } catch (error) {
    console.error("Protected PDF download failed:", error);
    return jsonError("We could not prepare this protected PDF. Please try again or contact the SOMFORGE administrator.", 500);
  }
});
