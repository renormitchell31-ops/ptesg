"""PTESG v1.2 - paper-trading, simulated execution and risk-journal layer.

100% paper-only and read-only toward the outside world:
  * market data comes from public Kraken order-book reads (via execution.py) and public
    Chainlink eth_call reads (via oracle.py) - nothing else is ever contacted;
  * there are no wallets, no signing material and no order placement: a "fill" is only a row in a
    local SQLite ledger (stdlib sqlite3, ACID, append-only trade journal);
  * every order is gated by the v1.1 execution audit (and the oracle check for ETH/BTC) before it is
    simulated, and fills are priced at the realistic order-book VWAP - never the mid-price.

Accounting conventions
  * buy:  base_qty = notional / VWAP; cash -= notional + fee; the fee is capitalised into the position cost basis.
  * sell: cash += notional - fee; realized PnL = (notional - fee) - cost basis of the quantity sold
          (cost basis includes the entry fee), so equity - starting_cash == realized + unrealized at all times.
  * avg_entry is the quantity-weighted average fill VWAP of the open position (excludes fees).
  * unrealized PnL is marked at the book mid and ignores the exit fee/slippage of liquidating.
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone

import execution
import oracle
from execution import PASS, WARN, BLOCK, worst

DEFAULT_LEDGER = os.path.join("~", ".ptesg", "ledger.db")
SCHEMA_VERSION = 1
DEFAULT_START_CASH = 100_000.0
DEFAULT_FEE_BPS = 10.0
DEFAULT_MAX_POSITION_PCT = 25.0
DEFAULT_MAX_ORDER_USD = 25_000.0

FILLED, BLOCKED, REJECTED = "FILLED", "BLOCKED", "REJECTED"
EPS = 1e-9

_DDL = [
    "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE account(
        id INTEGER PRIMARY KEY CHECK (id = 1),
        created_at TEXT NOT NULL,
        starting_cash REAL NOT NULL,
        cash REAL NOT NULL,
        fee_bps REAL NOT NULL,
        max_position_pct REAL NOT NULL,
        max_order_usd REAL NOT NULL)""",
    """CREATE TABLE positions(
        pair TEXT PRIMARY KEY,
        qty REAL NOT NULL,
        notional_cost_usd REAL NOT NULL,
        cost_usd REAL NOT NULL,
        last_mark REAL NOT NULL,
        updated_at TEXT NOT NULL)""",
    """CREATE TABLE trades(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts_utc TEXT NOT NULL,
        pair TEXT NOT NULL,
        side TEXT NOT NULL,
        status TEXT NOT NULL,
        requested_usd REAL,
        requested_base REAL,
        notional_usd REAL,
        base_qty REAL,
        mid_price REAL,
        fill_price REAL,
        slippage_bps REAL,
        slippage_usd REAL NOT NULL DEFAULT 0,
        fee_usd REAL NOT NULL DEFAULT 0,
        realized_pnl REAL NOT NULL DEFAULT 0,
        exec_verdict TEXT NOT NULL,
        oracle_verdict TEXT NOT NULL,
        allowed_warn INTEGER NOT NULL DEFAULT 0,
        reason TEXT NOT NULL,
        exec_json TEXT,
        oracle_json TEXT)""",
    "CREATE TRIGGER trades_no_update BEFORE UPDATE ON trades BEGIN SELECT RAISE(ABORT, 'trade journal is append-only'); END",
    "CREATE TRIGGER trades_no_delete BEFORE DELETE ON trades BEGIN SELECT RAISE(ABORT, 'trade journal is append-only'); END",
    """CREATE TABLE snapshots(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts_utc TEXT NOT NULL,
        kind TEXT NOT NULL,
        cash REAL NOT NULL,
        positions_value REAL NOT NULL,
        equity REAL NOT NULL)""",
]

_TRADE_COLS = ("ts_utc", "pair", "side", "status", "requested_usd", "requested_base", "notional_usd", "base_qty",
               "mid_price", "fill_price", "slippage_bps", "slippage_usd", "fee_usd", "realized_pnl",
               "exec_verdict", "oracle_verdict", "allowed_warn", "reason", "exec_json", "oracle_json")


class PaperError(ValueError):
    """User-facing paper-trading error (CLI exit code 1)."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_pair(pair: str) -> str:
    """Canonical USD-quoted pair key, e.g. 'xbt/usd' -> 'BTCUSD'."""
    p = pair.upper().replace("/", "").replace("-", "").replace("_", "").strip()
    if p.startswith("XBT"):
        p = "BTC" + p[3:]
    if len(p) <= 3 or not p.endswith("USD"):
        raise PaperError(f"unsupported pair {pair!r}: only USD-quoted pairs (e.g. SOLUSD) are supported")
    return p


def oracle_feed_for(pair: str) -> str | None:
    feed = pair[:-3] + "/USD"
    return feed if feed in oracle.FEEDS else None


def _walk_base(levels, qty: float) -> tuple[float, float]:
    """Trade qty base units through sorted levels -> (usd, base_filled)."""
    remaining, usd, got = qty, 0.0, 0.0
    for price, vol in levels:
        if remaining <= 1e-15:
            break
        take = min(vol, remaining)
        usd += take * price
        got += take
        remaining -= take
    return usd, got


def _drawdowns(series: list) -> tuple[float, float, float]:
    """(high_water_mark, current_drawdown_pct, max_drawdown_pct) for an equity series."""
    hwm, max_dd, cur = 0.0, 0.0, 0.0
    for e in series:
        hwm = max(hwm, e)
        cur = ((hwm - e) / hwm * 100.0) if hwm > 0 else 0.0
        max_dd = max(max_dd, cur)
    return hwm, cur, max_dd


# --- default (live, read-only) market data hooks; resolved lazily so tests can patch the modules ---
def _default_book(pair: str):
    return execution.fetch_kraken_depth(pair)


def _default_oracle(feed: str, spot):
    return oracle.check_feed(feed, spot=spot)


def _default_mark(pair: str) -> float:
    bids, asks, _ = execution.fetch_kraken_depth(pair, count=10)
    best_bid = max(float(b[0]) for b in bids)
    best_ask = min(float(a[0]) for a in asks)
    return (best_bid + best_ask) / 2.0


class PaperEngine:
    """Paper account over a local SQLite ledger. Market hooks are injectable for offline tests."""

    def __init__(self, ledger=None, book_fn=None, oracle_fn=None, mark_fn=None, thresholds=None, now_fn=None):
        self.path = os.path.expanduser(ledger or DEFAULT_LEDGER)
        self.book_fn = book_fn or _default_book
        self.oracle_fn = oracle_fn or _default_oracle
        self.mark_fn = mark_fn or _default_mark
        self.thresholds = thresholds
        self.now_fn = now_fn or utc_now
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(self.path, isolation_level=None, timeout=15.0)
        self.conn.row_factory = sqlite3.Row

    def close(self) -> None:
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ---- account lifecycle ----
    def _exists(self) -> bool:
        r = self.conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='account'").fetchone()
        return bool(r) and self.conn.execute("SELECT COUNT(*) FROM account").fetchone()[0] == 1

    def _account(self):
        if not self._exists():
            raise PaperError(f"ledger {self.path} is not initialised; run: guard.py paper init --ledger {self.path}")
        return self.conn.execute("SELECT * FROM account WHERE id=1").fetchone()

    def _create(self, cash, fee_bps, max_pct, max_order) -> dict:
        if not cash > 0:
            raise PaperError("starting cash must be > 0")
        if fee_bps < 0:
            raise PaperError("fee bps must be >= 0")
        if not 0 < max_pct <= 100:
            raise PaperError("max position pct must be in (0, 100]")
        if not max_order > 0:
            raise PaperError("max order USD must be > 0")
        ts = self.now_fn()
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            for name in ("snapshots", "trades", "positions", "account", "meta"):
                self.conn.execute("DROP TABLE IF EXISTS " + name)
            for stmt in _DDL:
                self.conn.execute(stmt)
            self.conn.execute("INSERT INTO meta VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
            self.conn.execute("INSERT INTO account VALUES(1,?,?,?,?,?,?)", (ts, cash, cash, fee_bps, max_pct, max_order))
            self.conn.execute("INSERT INTO snapshots(ts_utc,kind,cash,positions_value,equity) VALUES(?,?,?,?,?)",
                              (ts, "init", cash, 0.0, cash))
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        return self.account_dict()

    def init(self, cash=DEFAULT_START_CASH, fee_bps=DEFAULT_FEE_BPS, max_position_pct=DEFAULT_MAX_POSITION_PCT,
             max_order_usd=DEFAULT_MAX_ORDER_USD) -> dict:
        if self._exists():
            raise PaperError(f"ledger {self.path} already initialised; use 'paper reset' to start over")
        return self._create(cash, fee_bps, max_position_pct, max_order_usd)

    def reset(self, cash=None, fee_bps=None, max_position_pct=None, max_order_usd=None) -> dict:
        """Wipe the ledger and re-create the account; unspecified settings keep their previous values."""
        old = self._account() if self._exists() else None

        def pick(new, key, dflt):
            return new if new is not None else (old[key] if old else dflt)

        return self._create(pick(cash, "starting_cash", DEFAULT_START_CASH), pick(fee_bps, "fee_bps", DEFAULT_FEE_BPS),
                            pick(max_position_pct, "max_position_pct", DEFAULT_MAX_POSITION_PCT),
                            pick(max_order_usd, "max_order_usd", DEFAULT_MAX_ORDER_USD))

    def account_dict(self) -> dict:
        a = self._account()
        return {"ledger": self.path, "created_at": a["created_at"], "starting_cash": a["starting_cash"],
                "cash": a["cash"], "fee_bps": a["fee_bps"], "max_position_pct": a["max_position_pct"],
                "max_order_usd": a["max_order_usd"]}

    # ---- helpers ----
    def _position(self, pair: str):
        return self.conn.execute("SELECT * FROM positions WHERE pair=?", (pair,)).fetchone()

    def _positions(self) -> list:
        return self.conn.execute("SELECT * FROM positions ORDER BY pair").fetchall()

    def _journal(self, **c) -> int:
        zero = {"slippage_usd", "fee_usd", "realized_pnl", "allowed_warn"}
        vals = [(c.get(k) or 0) if k in zero else c.get(k) for k in _TRADE_COLS]
        cur = self.conn.execute(
            "INSERT INTO trades(" + ",".join(_TRADE_COLS) + ") VALUES(" + ",".join("?" * len(_TRADE_COLS)) + ")", vals)
        return cur.lastrowid

    # ---- gated simulated execution ----
    def trade(self, side, pair, amount=None, *, in_base=False, sell_all=False, allow_warn=False) -> dict:
        """Simulate one order. amount is USD notional (or base units when in_base)."""
        side = side.lower()
        if side not in ("buy", "sell"):
            raise PaperError("side must be 'buy' or 'sell'")
        pair = normalize_pair(pair)
        if sell_all and side != "sell":
            raise PaperError("--all only applies to sell")
        if sell_all:
            amount = None
        elif amount is None or not amount > 0:
            raise PaperError("amount must be a positive number")
        if in_base and side == "buy":
            raise PaperError("buy amounts are USD notionals (--base applies to sell only)")

        acct = self._account()
        pos = self._position(pair)
        fee_rate = acct["fee_bps"] / 10_000.0
        ts = self.now_fn()
        req_usd = amount if (not in_base and not sell_all) else None
        req_base = (pos["qty"] if (sell_all and pos) else amount) if (in_base or sell_all) else None
        ctx = dict(ts_utc=ts, pair=pair, side=side, requested_usd=req_usd, requested_base=req_base,
                   exec_verdict="SKIPPED", oracle_verdict="SKIPPED", allowed_warn=0)

        def reject(reasons, status=REJECTED, **extra):
            row = dict(ctx, status=status, reason="; ".join(reasons), **extra)
            tid = self._journal(**row)
            return self._result(tid, row, reasons, acct["cash"], pos)

        # cheap pre-checks (no network)
        if side == "sell" and (pos is None or pos["qty"] <= EPS):
            return reject([f"no open {pair} position to sell (naked shorting is not allowed)"])
        if req_usd is not None:
            if req_usd > acct["max_order_usd"] + EPS:
                return reject([f"order \x24{req_usd:,.2f} exceeds max single-order cap \x24{acct['max_order_usd']:,.2f}"])
            need = req_usd * (1 + fee_rate)
            if side == "buy" and need > acct["cash"] + EPS:
                return reject([f"insufficient cash: need \x24{need:,.2f} (incl. fee), have \x24{acct['cash']:,.2f}"])
        if side == "sell" and req_base is not None and req_base > pos["qty"] * (1 + 1e-12) + EPS:
            return reject([f"insufficient position: sell {req_base:.8g} > held {pos['qty']:.8g} {pair}"])

        # live read-only order book + execution audit
        bids, asks, key = self.book_fn(pair)
        if req_usd is not None:
            usd_size = req_usd
        else:
            levels = sorted(execution._norm_levels(bids if side == "sell" else asks), key=lambda x: -x[0])
            usd_est, got = _walk_base(levels, req_base)
            usd_size = usd_est if got >= req_base * (1 - 1e-12) else usd_est + (req_base - got) * (levels[-1][0] if levels else 1.0)
        if not usd_size > 0:
            raise PaperError("order size resolves to zero notional")
        rep = execution.audit_book(bids, asks, side, usd_size, pair=key, thresholds=self.thresholds)

        orep, o_verdict, o_err = None, "N/A", None
        feed = oracle_feed_for(pair)
        if feed:
            try:
                orep = self.oracle_fn(feed, rep.mid)
                o_verdict = orep.verdict
            except Exception as e:  # fail closed: an unverifiable oracle is never a pass
                o_verdict, o_err = "ERROR", f"{type(e).__name__}: {e}"

        exec_json = json.dumps(rep.to_dict(), default=str)
        oracle_json = json.dumps(orep.to_dict(), default=str) if orep else (json.dumps({"error": o_err}) if o_err else None)

        if rep.vwap is not None:
            base_qty = req_base if req_base is not None else rep.filled_usd / rep.vwap
            notional = base_qty * rep.vwap
            slip_usd = max(0.0, (rep.vwap - rep.mid) * base_qty if side == "buy" else (rep.mid - rep.vwap) * base_qty)
        else:
            base_qty, notional, slip_usd = 0.0, 0.0, 0.0
        fee = notional * fee_rate
        metrics = dict(notional_usd=notional, base_qty=base_qty, mid_price=rep.mid, fill_price=rep.vwap,
                       slippage_bps=rep.slippage_bps, exec_verdict=rep.verdict, oracle_verdict=o_verdict,
                       exec_json=exec_json, oracle_json=oracle_json)
        ctx.update(exec_verdict=rep.verdict, oracle_verdict=o_verdict)

        reasons = [f"execution {rep.verdict}: " + "; ".join(rep.reasons)]
        if orep:
            reasons.append(f"oracle {orep.verdict}: " + "; ".join(orep.reasons))
        if o_err:
            reasons.append(f"oracle check unavailable (fail-closed): {o_err}")
        overall = worst(rep.verdict, o_verdict if o_verdict in (PASS, WARN, BLOCK) else PASS)

        if overall == BLOCK:
            return self._wrap(reject(["blocked by PTESG guard"] + reasons, BLOCKED, **metrics), rep, orep)
        if o_err:
            return self._wrap(reject(["oracle verdict unavailable"] + reasons, REJECTED, **metrics), rep, orep)
        if overall == WARN:
            if not allow_warn:
                return self._wrap(reject(["WARN verdict rejected (re-run with --allow-warn to override)"] + reasons,
                                         REJECTED, **metrics), rep, orep)
            ctx["allowed_warn"] = 1
            reasons.append("WARN overridden with --allow-warn")

        # risk rules (need the realised fill figures)
        violations = []
        if notional > acct["max_order_usd"] + EPS:
            violations.append(f"order \x24{notional:,.2f} exceeds max single-order cap \x24{acct['max_order_usd']:,.2f}")
        others = sum(p["qty"] * p["last_mark"] for p in self._positions() if p["pair"] != pair)
        if side == "buy":
            if notional + fee > acct["cash"] + EPS:
                violations.append(f"insufficient cash: need \x24{notional + fee:,.2f} (incl. fee), have \x24{acct['cash']:,.2f}")
            pos_val = ((pos["qty"] if pos else 0.0) + base_qty) * rep.mid
            equity_after = acct["cash"] - notional - fee + others + pos_val
            pct = pos_val / equity_after * 100.0 if equity_after > 0 else 100.0
            if pct > acct["max_position_pct"] + 1e-9:
                violations.append(f"position concentration {pct:.2f}% of equity > cap {acct['max_position_pct']:.2f}%")
        elif base_qty > pos["qty"] * (1 + 1e-12) + EPS:
            violations.append(f"insufficient position: sell {base_qty:.8g} > held {pos['qty']:.8g} {pair}")
        if violations:
            return self._wrap(reject(violations + reasons, REJECTED, **metrics), rep, orep)

        # fill: one ACID transaction
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self.conn.execute("SELECT cash FROM account WHERE id=1").fetchone()
            cur_pos = self._position(pair)
            if abs(cur["cash"] - acct["cash"]) > 1e-9 or (cur_pos["qty"] if cur_pos else 0) != (pos["qty"] if pos else 0):
                raise RuntimeError("ledger changed concurrently; retry the order")
            realized = 0.0
            if side == "buy":
                cash_after = acct["cash"] - notional - fee
                q0 = pos["qty"] if pos else 0.0
                n0 = pos["notional_cost_usd"] if pos else 0.0
                c0 = pos["cost_usd"] if pos else 0.0
                self.conn.execute(
                    "INSERT INTO positions VALUES(?,?,?,?,?,?) ON CONFLICT(pair) DO UPDATE SET qty=excluded.qty,"
                    "notional_cost_usd=excluded.notional_cost_usd,cost_usd=excluded.cost_usd,"
                    "last_mark=excluded.last_mark,updated_at=excluded.updated_at",
                    (pair, q0 + base_qty, n0 + notional, c0 + notional + fee, rep.mid, ts))
            else:
                cash_after = acct["cash"] + notional - fee
                closing = base_qty >= pos["qty"] * (1 - 1e-12)
                frac = 1.0 if closing else base_qty / pos["qty"]
                realized = (notional - fee) - pos["cost_usd"] * frac
                if closing:
                    self.conn.execute("DELETE FROM positions WHERE pair=?", (pair,))
                else:
                    self.conn.execute(
                        "UPDATE positions SET qty=?,notional_cost_usd=?,cost_usd=?,last_mark=?,updated_at=? WHERE pair=?",
                        (pos["qty"] - base_qty, pos["notional_cost_usd"] * (1 - frac), pos["cost_usd"] * (1 - frac),
                         rep.mid, ts, pair))
            self.conn.execute("UPDATE account SET cash=? WHERE id=1", (cash_after,))
            pos_value = sum(p["qty"] * p["last_mark"] for p in self._positions())
            self.conn.execute("INSERT INTO snapshots(ts_utc,kind,cash,positions_value,equity) VALUES(?,?,?,?,?)",
                              (ts, "fill", cash_after, pos_value, cash_after + pos_value))
            row = dict(ctx, **metrics, status=FILLED, slippage_usd=slip_usd, fee_usd=fee, realized_pnl=realized,
                       reason="; ".join(reasons))
            tid = self._journal(**row)
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        return self._wrap(self._result(tid, row, reasons, cash_after, self._position(pair)), rep, orep)

    @staticmethod
    def _wrap(result: dict, rep, orep) -> dict:
        result["execution"] = rep.to_dict() if rep else None
        result["oracle"] = orep.to_dict() if orep else None
        return result

    @staticmethod
    def _result(tid, row, reasons, cash_after, pos) -> dict:
        keys = ("ts_utc", "pair", "side", "status", "requested_usd", "requested_base", "notional_usd", "base_qty",
                "mid_price", "fill_price", "slippage_bps", "slippage_usd", "fee_usd", "realized_pnl",
                "exec_verdict", "oracle_verdict")
        out = {"trade_id": tid}
        out.update({k: row.get(k) for k in keys})
        out["allowed_warn"] = bool(row.get("allowed_warn"))
        out["reason"] = row["reason"]
        out["reasons"] = reasons
        out["cash_after"] = cash_after
        out["position_after"] = ({"qty": pos["qty"], "avg_entry": pos["notional_cost_usd"] / pos["qty"]}
                                 if pos and pos["qty"] > 0 else None)
        out["filled"] = row["status"] == FILLED
        out["execution"] = None
        out["oracle"] = None
        return out

    # ---- portfolio status ----
    def status(self, record_snapshot: bool = True) -> dict:
        acct = self._account()
        ts = self.now_fn()
        positions, total_value, total_cost = [], 0.0, 0.0
        for p in self._positions():
            try:
                mark, src = float(self.mark_fn(p["pair"])), "live"
                if not mark > 0:
                    raise ValueError("non-positive mark")
            except Exception:
                mark, src = p["last_mark"], "last-known"
            value = p["qty"] * mark
            unreal = value - p["cost_usd"]
            positions.append({"pair": p["pair"], "qty": p["qty"], "avg_entry": p["notional_cost_usd"] / p["qty"],
                              "mark": mark, "mark_source": src, "market_value": value, "cost_basis": p["cost_usd"],
                              "unrealized_pnl": unreal,
                              "unrealized_pct": (unreal / p["cost_usd"] * 100.0) if p["cost_usd"] > 0 else 0.0})
            total_value += value
            total_cost += p["cost_usd"]
            self.conn.execute("UPDATE positions SET last_mark=?, updated_at=? WHERE pair=?", (mark, ts, p["pair"]))
        equity = acct["cash"] + total_value
        for q in positions:
            q["weight_pct"] = q["market_value"] / equity * 100.0 if equity > 0 else 0.0
        if record_snapshot:
            self.conn.execute("INSERT INTO snapshots(ts_utc,kind,cash,positions_value,equity) VALUES(?,?,?,?,?)",
                              (ts, "status", acct["cash"], total_value, equity))
        series = [r[0] for r in self.conn.execute("SELECT equity FROM snapshots ORDER BY id")]
        if not record_snapshot:
            series.append(equity)
        hwm, cur_dd, max_dd = _drawdowns(series)
        agg = self.conn.execute(
            "SELECT COALESCE(SUM(fee_usd),0), COALESCE(SUM(slippage_usd),0), COALESCE(SUM(realized_pnl),0) "
            "FROM trades WHERE status='FILLED'").fetchone()
        sells = self.conn.execute("SELECT COUNT(*), COALESCE(SUM(realized_pnl>0),0) FROM trades "
                                  "WHERE status='FILLED' AND side='sell'").fetchone()
        counts = {r[0]: r[1] for r in self.conn.execute("SELECT status, COUNT(*) FROM trades GROUP BY status")}
        start = acct["starting_cash"]
        return {
            "ledger": self.path, "as_of": ts, "starting_cash": start, "cash": acct["cash"],
            "positions_value": total_value, "equity": equity,
            "unrealized_pnl": total_value - total_cost,
            "unrealized_pct": ((total_value - total_cost) / total_cost * 100.0) if total_cost > 0 else None,
            "realized_pnl": agg[2], "total_pnl": equity - start, "total_return_pct": (equity - start) / start * 100.0,
            "closed_sells": sells[0], "winning_sells": int(sells[1]),
            "win_rate_pct": (sells[1] / sells[0] * 100.0) if sells[0] else None,
            "fees_paid": agg[0], "slippage_cost_usd": agg[1],
            "high_water_mark": hwm, "current_drawdown_pct": cur_dd, "max_drawdown_pct": max_dd,
            "orders": {"filled": counts.get(FILLED, 0), "blocked": counts.get(BLOCKED, 0),
                       "rejected": counts.get(REJECTED, 0)},
            "positions": positions,
            "config": {"fee_bps": acct["fee_bps"], "max_position_pct": acct["max_position_pct"],
                       "max_order_usd": acct["max_order_usd"]},
        }

    # ---- audit journal ----
    def history(self, limit=20, blocked_only: bool = False) -> list:
        """Newest first. limit=None returns everything; blocked_only keeps BLOCKED/REJECTED attempts."""
        self._account()
        sql = "SELECT * FROM trades" + (" WHERE status <> 'FILLED'" if blocked_only else "") + " ORDER BY id DESC"
        args = ()
        if limit is not None:
            sql += " LIMIT ?"
            args = (int(limit),)
        out = []
        for r in self.conn.execute(sql, args):
            d = {k: r[k] for k in r.keys() if k not in ("exec_json", "oracle_json")}
            d["allowed_warn"] = bool(d["allowed_warn"])
            d["execution"] = json.loads(r["exec_json"]) if r["exec_json"] else None
            d["oracle"] = json.loads(r["oracle_json"]) if r["oracle_json"] else None
            out.append(d)
        return out
