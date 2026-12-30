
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
    await crypto.subtle.sign(
      "HMAC",
      cryptoKey,
      encoder.encode(message)
    )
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

async function verifyTelegram(
  initData: string,
  botToken: string
) {
  if (typeof initData !== "string" || !initData) {
    throw new Error("Telegram data missing");
  }

  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");

  if (!receivedHash) {
    throw new Error("Telegram signature missing");
  }

  const authDate = Number(params.get("auth_date"));

  if (
    !authDate ||
    Math.abs(Date.now() / 1000 - authDate) > 86400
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

  if (!userText) {
    throw new Error("Telegram user missing");
  }

  const user = JSON.parse(userText);

  if (!user.id) {
    throw new Error("Invalid Telegram user");
  }

  return user;
}

function reply(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

function validAmount(value: unknown) {
  const amount = Number(value);

  if (
    !Number.isFinite(amount) ||
    !Number.isInteger(amount) ||
    amount < 50
  ) {
    throw new Error("Minimum amount is 50 ETB. Use whole ETB amounts.");
  }

  return amount;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    if (req.method !== "POST") {
      return reply({ error: "POST required" }, 405);
    }

    const botToken = Deno.env.get("TELEGRAM_BOT_TOKEN");
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    const adminId = Deno.env.get("SUPER_ADMIN_TELEGRAM_ID");

    if (!botToken || !supabaseUrl || !serviceKey || !adminId) {
      throw new Error("Server configuration missing");
    }

    const body = await req.json();

    const telegramUser = await verifyTelegram(
      body.initData,
      botToken
    );

    const telegramId = String(telegramUser.id);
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

    if (!player) {
      throw new Error("Player account not found");
    }

    const action = body.action;

    // ADMIN: VIEW PENDING PAYMENT REQUESTS
    if (action === "admin_requests") {
      if (!isAdmin) {
        return reply({ error: "Admin access denied" }, 403);
      }

      const [depositResult, withdrawalResult] =
        await Promise.all([
          db.from("deposits")
            .select("*")
            .eq("status", "pending")
            .order("created_at", { ascending: true }),

          db.from("withdrawals")
            .select("*")
            .in("status", ["pending", "approved"])
            .order("created_at", { ascending: true }),
        ]);

      if (depositResult.error) throw depositResult.error;
      if (withdrawalResult.error) throw withdrawalResult.error;

      return reply({
        deposits: depositResult.data,
        withdrawals: withdrawalResult.data,
      });
    }

    // ADMIN: APPROVE OR REJECT DEPOSIT
    if (action === "admin_process_deposit") {
      if (!isAdmin) {
        return reply({ error: "Admin access denied" }, 403);
      }

      const depositId = String(body.deposit_id || "");
      const decision = body.decision;

      if (!depositId) {
        throw new Error("Deposit ID required");
      }

      if (!["approved", "rejected"].includes(decision)) {
        throw new Error("Invalid deposit decision");
      }

      const { data, error } = await db.rpc(
        "process_bingo_deposit",
        {
          p_deposit_id: depositId,
          p_decision: decision,
          p_admin_id: telegramId,
        }
      );

      if (error) throw error;

      return reply({
        success: true,
        result: data,
      });
    }

    // ADMIN: APPROVE, PAY OR REJECT WITHDRAWAL
    if (action === "admin_process_withdrawal") {
      if (!isAdmin) {
        return reply({ error: "Admin access denied" }, 403);
      }

      const withdrawalId = String(body.withdrawal_id || "");
      const decision = body.decision;

      if (!withdrawalId) {
        throw new Error("Withdrawal ID required");
      }

      if (!["approved", "paid", "rejected"].includes(decision)) {
        throw new Error("Invalid withdrawal decision");
      }

      const reference =
        body.transaction_reference == null
          ? null
          : String(body.transaction_reference).trim();

      if (
        decision === "paid" &&
        (!reference || reference.length > 100)
      ) {
        throw new Error("Valid payment reference required");
      }

      const { data, error } = await db.rpc(
        "process_bingo_withdrawal",
        {
          p_withdrawal_id: withdrawalId,
          p_decision: decision,
          p_admin_id: telegramId,
          p_transaction_reference: reference,
        }
      );

      if (error) throw error;

      return reply({
        success: true,
        result: data,
      });
    }

    // ENSURE PLAYER HAS A WALLET
    const { error: walletCreateError } = await db
      .from("wallets")
      .upsert(
        { player_id: player.id },
        {
          onConflict: "player_id",
          ignoreDuplicates: true,
        }
      );

    if (walletCreateError) throw walletCreateError;

    // PLAYER: VIEW WALLET AND HISTORY
    if (action === "get_wallet") {
      const [walletResult, transactionResult,
        depositResult, withdrawalResult] = await Promise.all([
        db.from("wallets")
          .select("main_balance, bonus_balance")
          .eq("player_id", player.id)
          .single(),

        db.from("wallet_transactions")
          .select("*")
          .eq("player_id", player.id)
          .order("created_at", { ascending: false })
          .limit(50),

        db.from("deposits")
          .select("*")
          .eq("player_id", player.id)
          .order("created_at", { ascending: false })
          .limit(30),

        db.from("withdrawals")
          .select("*")
          .eq("player_id", player.id)
          .order("created_at", { ascending: false })
          .limit(30),
      ]);

      if (walletResult.error) throw walletResult.error;
      if (transactionResult.error) throw transactionResult.error;
      if (depositResult.error) throw depositResult.error;
      if (withdrawalResult.error) throw withdrawalResult.error;

      return reply({
        wallet: walletResult.data,
        transactions: transactionResult.data,
        deposits: depositResult.data,
        withdrawals: withdrawalResult.data,
      });
    }

    // PLAYER: SUBMIT DEPOSIT REQUEST
    if (action === "deposit") {
      const amount = validAmount(body.amount);
      const method = body.payment_method;
      const reference = String(
        body.transaction_reference || ""
      ).trim();

      if (!["telebirr", "mpesa"].includes(method)) {
        throw new Error("Choose Telebirr or M-Pesa");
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

      if (error) {
        if (error.code === "23505") {
          throw new Error("This payment reference has already been submitted");
        }
        throw error;
      }

      return reply({
        success: true,
        message: "Deposit request submitted",
        request: data,
      });
    }

    // PLAYER: REQUEST TELEBIRR WITHDRAWAL
    if (action === "withdraw") {
      const amount = validAmount(body.amount);
      const phone = String(body.destination_phone || "").trim();

      if (!/^(\+251|0)9\d{8}$/.test(phone)) {
        throw new Error("Enter a valid Ethiopian Telebirr number");
      }

      const { data, error } = await db.rpc(
        "request_bingo_withdrawal",
        {
          p_player_id: player.id,
          p_amount: amount,
          p_phone: phone,
        }
      );

      if (error) throw error;

      return reply({
        success: true,
        message: "Withdrawal request submitted",
        result: data,
      });
    }

    return reply({ error: "Unknown action" }, 400);

  } catch (error) {
    return reply({
      error: error instanceof Error
        ? error.message
        : "Unexpected server error",
    }, 400);
  }
});
