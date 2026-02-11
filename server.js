const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const db = require("./db");

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret-change-me";

app.use(cors());
app.use(express.json());

// Frontend ile aynı default state yapısı
const defaultState = {
  plans: [],
  expenses: [],
  categories: ["Market", "Ulaşım"],
  savedCards: ["Nakit", "Kredi Kartı"],
  dailyBudget: 0
};

function signToken(user) {
  return jwt.sign(
    { userId: user.id, username: user.username },
    JWT_SECRET,
    { expiresIn: "30d" }
  );
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const [, token] = authHeader.split(" ");
  if (!token) {
    return res.status(401).json({ error: "Yetkilendirme gerekli" });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = { id: payload.userId, username: payload.username };
    next();
  } catch (err) {
    return res.status(401).json({ error: "Geçersiz veya süresi dolmuş token" });
  }
}

// Kullanıcı girişi (yoksa otomatik oluştur)
app.post("/login", (req, res) => {
  const { username, password } = req.body || {};

  if (!username || !password) {
    return res
      .status(400)
      .json({ error: "Kullanıcı adı ve şifre zorunludur." });
  }

  const trimmedUsername = String(username).trim();
  if (!trimmedUsername) {
    return res.status(400).json({ error: "Geçerli bir kullanıcı adı girin." });
  }

  db.get(
    "SELECT * FROM users WHERE username = ?",
    [trimmedUsername],
    (err, user) => {
      if (err) {
        console.error("DB error /login:", err);
        return res.status(500).json({ error: "Sunucu hatası" });
      }

      // Kullanıcı yoksa otomatik oluştur
      if (!user) {
        const passwordHash = bcrypt.hashSync(String(password), 10);
        db.run(
          "INSERT INTO users (username, password_hash) VALUES (?, ?)",
          [trimmedUsername, passwordHash],
          function (insertErr) {
            if (insertErr) {
              console.error("DB error insert user:", insertErr);
              return res.status(500).json({ error: "Sunucu hatası" });
            }

            const newUser = { id: this.lastID, username: trimmedUsername };
            const token = signToken(newUser);

            // Bu kullanıcı için boş state oluştur
            db.run(
              "INSERT INTO user_state (user_id, state_json) VALUES (?, ?)",
              [newUser.id, JSON.stringify(defaultState)],
              (stateErr) => {
                if (stateErr) {
                  console.error("DB error insert state:", stateErr);
                }
                return res.json({
                  token,
                  username: newUser.username,
                  state: defaultState
                });
              }
            );
          }
        );
        return;
      }

      // Kullanıcı var -> şifre kontrolü
      const ok = bcrypt.compareSync(String(password), user.password_hash);
      if (!ok) {
        return res.status(401).json({ error: "Hatalı kullanıcı adı veya şifre." });
      }

      const token = signToken(user);

      db.get(
        "SELECT state_json FROM user_state WHERE user_id = ?",
        [user.id],
        (stateErr, row) => {
          if (stateErr) {
            console.error("DB error select state:", stateErr);
            return res.status(500).json({ error: "Sunucu hatası" });
          }

          let state = defaultState;
          if (row && row.state_json) {
            try {
              const parsed = JSON.parse(row.state_json);
              state = { ...defaultState, ...parsed };
            } catch (e) {
              console.warn("State parse error, default kullanılıyor:", e);
            }
          }

          return res.json({
            token,
            username: user.username,
            state
          });
        }
      );
    }
  );
});

// Oturum açmış kullanıcının state'ini getir
app.get("/state", authMiddleware, (req, res) => {
  const userId = req.user.id;
  db.get(
    "SELECT state_json FROM user_state WHERE user_id = ?",
    [userId],
    (err, row) => {
      if (err) {
        console.error("DB error /state GET:", err);
        return res.status(500).json({ error: "Sunucu hatası" });
      }

      let state = defaultState;
      if (row && row.state_json) {
        try {
          const parsed = JSON.parse(row.state_json);
          state = { ...defaultState, ...parsed };
        } catch (e) {
          console.warn("State parse error, default kullanılıyor:", e);
        }
      }

      return res.json({ state });
    }
  );
});

// Oturum açmış kullanıcının state'ini kaydet
app.post("/state", authMiddleware, (req, res) => {
  const userId = req.user.id;
  const incomingState = req.body && req.body.state;

  if (!incomingState || typeof incomingState !== "object") {
    return res.status(400).json({ error: "Geçersiz state verisi." });
  }

  const mergedState = { ...defaultState, ...incomingState };
  const stateJson = JSON.stringify(mergedState);

  db.run(
    `INSERT INTO user_state (user_id, state_json)
     VALUES (?, ?)
     ON CONFLICT(user_id) DO UPDATE SET state_json = excluded.state_json`,
    [userId, stateJson],
    (err) => {
      if (err) {
        console.error("DB error /state POST:", err);
        return res.status(500).json({ error: "Sunucu hatası" });
      }
      return res.json({ success: true });
    }
  );
});

app.get("/", (req, res) => {
  res.json({ ok: true, message: "Plan & Budget API çalışıyor." });
});

app.listen(PORT, () => {
  console.log(`API http://localhost:${PORT} üzerinde çalışıyor`);
});

