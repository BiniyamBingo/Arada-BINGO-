
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const encoder = new TextEncoder();

async function hmac(key: Uint8Array, message: string) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(message))
  );
}

function hex(bytes: Uint8Array) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

async function verifyTelegram(initData: string, botToken: string) {
  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");

  if (!receivedHash) throw new Error("Missing Telegram signature");

  const authDate = Number(params.get("auth_date"));

  if (
    !authDate ||
    Math.abs(Date.now() / 1000 - authDate) > 300
  ) {
    throw new Error("Telegram session expired. Reopen the app.");
  }

  params.delete("hash");

  const checkString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secret = await hmac(
    encoder.encode("WebAppData"),
    botToken
  );

  const calculatedHash = hex(
    await hmac(secret, checkString)
  );

  if (!safeEqual(calculatedHash, receivedHash)) {
    throw new Error("Telegram verification failed");
  }

  const userText = params.get("user");
  if (!userText) throw new Error("Telegram user missing");

  const user = JSON.parse(userText);

  if (!user.id) throw new Error("Invalid Telegram user");

  return user;
}

function response(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    if (req.method !== "POST") {
      return response({ error: "POST required" }, 405);
    }

    const botToken = Deno.env.get("TELEGRAM_BOT_TOKEN");
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    const adminId = Deno.env.get("SUPER_ADMIN_TELEGRAM_ID");

    if (!botToken || !supabaseUrl || !serviceKey || !adminId) {
      throw new Error("Server configuration missing");
    }

    const body = await req.json();

    const user = await verifyTelegram(body.initData, botToken);
    const telegramId = String(user.id);
    const isAdmin = telegramId === adminId;

    const db = createClient(supabaseUrl, serviceKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });

    const { data: player, error: playerError } = await db
      .from("players")
      .select("id, telegram_id, username, display_name")
      .eq("telegram_id", telegramId)
      .maybeSingle();

    if (playerError) throw playerError;
    if (!player) throw new Error("Player account not found");

    const { data: wallet, error: walletError } = await db
      .from("wallets")
      .select("id, main_balance, bonus_balance")
      .eq("player_id", player.id)
      .maybeSingle();

    if (walletError) throw walletError;

    if (!wallet) {
      const { error } = await db.from("wallets").insert({
        player_id: player.id,
        main_balance: 0,
        bonus_balance: 0,
      });
      if (error) throw error;
    }

    const action = body.action;

    // PLAYER: VIEW WALLET AND HISTORY
    if (action === "get_wallet") {
      const { data: currentWallet, error } = await db
        .from("wallets")
        .select("main_balance, bonus_balance")
        .eq("player_id", player.id)
        .single();

      if (error) throw error;

      const { data: transactions, error: historyError } = await db
        .from("wallet_transactions")
        .select("*")
        .eq("player_id", player.id)
        .order("created_at", { ascending: false })
        .limit(50);

      if (historyError) throw historyError;

      return response({
        wallet: currentWallet,
        transactions,
      });
    }

    // PLAYER: SUBMIT DEPOSIT REQUEST
    if (action === "deposit") {
      const amount = Number(body.amount);
      const method = body.payment_method;
      const reference = String(body.transaction_reference || "").trim();

      if (!Number.isFinite(amount) || amount < 50) {
        throw new Error("Minimum deposit is 50 ETB");
      }

      if (!Number.isInteger(amount)) {
        throw new Error("Enter a whole ETB amount");
      }

      if (!["telebirr", "mpesa"].includes(method)) {
        throw new Error("Unsupported deposit method");
      }

      if (reference.length < 5 || reference.length > 100) {
        throw new Error("Enter a valid transaction reference");
      }

      const { data, error } = await db
        .from("deposits")
        .insert({
          player_id: player.id,
          amount,
          payment_method: method,
          transaction_reference: reference,
          status: "pending",
        })
        .select("id, amount, payment_method, status, created_at")
        .single();

      if (error) throw error;

      return response({
        success: true,
        message: "Deposit request submitted",
        request: data,
      });
    }

    // PLAYER: SUBMIT WITHDRAWAL REQUEST
    if (action === "withdraw") {
      const amount = Number(body.amount);
      const phone = String(body.destination_phone || "").trim();

      if (!Number.isFinite(amount) || amount < 50) {
        throw new Error("Minimum withdrawal is 50 ETB");
      }

      if (!Number.isInteger(amount)) {
        throw new Error("Enter a whole ETB amount");
      }

      if (!/^(\+251|0)9\d{8}$/.test(phone)) {
        throw new Error("Enter a valid Telebirr phone number");
      }

      // Atomic balance reservation must be implemented by the
      // database RPC before withdrawal requests are enabled.
      return response({
        error: "Withdrawal service is not activated yet",
      }, 503);
    }

    // ADMIN: VIEW ALL PAYMENT REQUESTS
    if (action === "admin_requests") {
      if (!isAdmin) {
        return response({ error: "Admin access denied" }, 403);
      }

      const [deposits, withdrawals] = await Promise.all([
        db.from("deposits")
          .select("*")
          .eq("status", "pending")
          .order("created_at", { ascending: true }),

        db.from("withdrawals")
          .select("*")
          .in("status", ["pending", "approved"])
          .order("created_at", { ascending: true }),
      ]);

      if (deposits.error) throw deposits.error;
      if (withdrawals.error) throw withdrawals.error;

      return response({
        deposits: deposits.data,
        withdrawals: withdrawals.data,
      });
    }

    return response({ error: "Unknown action" }, 400);

  } catch (error) {
    return response({
      error: error instanceof Error
        ? error.message
        : "Unexpected server error",
    }, 400);
  }
});
