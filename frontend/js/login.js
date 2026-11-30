// Sign-in form. Handles the optional second step (TOTP).
const f = document.getElementById("f");
const err = document.getElementById("err");
f.addEventListener("submit", async (e) => {
  e.preventDefault();
  err.textContent = "";
  const btn = f.querySelector("button");
  btn.disabled = true;
  const body = { username: f.username.value.trim(), password: f.password.value };
  if (f.totp.value) body.totp = f.totp.value.trim();
  try {
    const r = await fetch("/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await r.json();
    if (!r.ok) throw new Error(data.detail || "Sign-in failed");
    if (data.totp_required) {
      document.getElementById("totp-wrap").classList.remove("hidden");
      f.totp.focus();
      err.textContent = "Enter the 6-digit code from your authenticator app.";
      return;
    }
    location.href = data.must_change_pw ? "/#/settings" : "/";
  } catch (ex) {
    err.textContent = ex.message;
  } finally {
    btn.disabled = false;
  }
});
