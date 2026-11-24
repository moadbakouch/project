"""Les features TEMPS REEL doivent etre egales aux features SQL hors ligne (pas de decalage
entre l'entrainement et la production) et ne jamais lire le futur."""
from datetime import date, datetime

import duckdb
import pandas as pd
import pytest

from secumon.fraud import synthetic
from secumon.fraud.features import OnlineFeatureStore, Profile, Tx, haversine_km
from secumon.ml.features import context, velocity

VELOCITY = ["n_tx_1h", "n_tx_24h", "n_tx_7d", "amt_sum_1h", "amt_sum_24h", "n_err_24h",
            "secs_since_prev"]
CONTEXT = ["amt_ratio_avg_90d", "amt_zscore_90d", "n_purchases_90d", "dist_home_km",
           "dist_prev_km", "hours_since_prev_phys", "speed_kmh", "country_new", "mcc_new",
           "merchant_new"]


@pytest.fixture(scope="module")
def rows():
    return synthetic.simulate_population(n_customers=25, days=45, seed=7, fraud_rate=0.02)


def _offline(tmp_path, rows):
    users = sorted({r.tx.user_id for r in rows})
    uid = {u: i for i, u in enumerate(users)}
    tx = pd.DataFrame({
        "tx_id": range(len(rows)),
        "user_id": [uid[r.tx.user_id] for r in rows],
        "card_id": [r.tx.card_id for r in rows],
        "ts": pd.to_datetime([r.tx.ts for r in rows]).astype("datetime64[us]"),
        "amount": [r.tx.amount for r in rows],
        "mcc": [r.tx.mcc for r in rows],
        "merchant_id": [r.tx.merchant_id for r in rows],
        "merchant_country": [r.tx.merchant_country for r in rows],
        "is_online": [r.tx.is_online for r in rows],
        "errors": ["Bad PIN" if r.error else None for r in rows],
    })
    geo = pd.DataFrame({
        "tx_id": range(len(rows)),
        "merchant_lat": [r.tx.merchant_lat for r in rows],
        "merchant_lon": [r.tx.merchant_lon for r in rows],
        "geo_precision": [r.tx.geo_precision for r in rows],
    })
    homes = {}
    for r in rows:
        homes.setdefault(uid[r.tx.user_id], (r.profile.home_lat, r.profile.home_lon))
    customers = pd.DataFrame({"user_id": list(homes), "home_lat": [h[0] for h in homes.values()],
                              "home_lon": [h[1] for h in homes.values()]})
    paths = {n: tmp_path / f"{n}.parquet" for n in ("tx", "geo", "customers", "vel", "ctx")}
    tx.to_parquet(paths["tx"], index=False)
    geo.to_parquet(paths["geo"], index=False)
    customers.to_parquet(paths["customers"], index=False)
    con = duckdb.connect()
    velocity.build_velocity(con, paths["tx"], paths["vel"])
    context.build_context(con, paths["tx"], paths["geo"], paths["customers"], paths["ctx"])
    return (pd.read_parquet(paths["vel"]).set_index("tx_id").sort_index()
            .join(pd.read_parquet(paths["ctx"]).set_index("tx_id")))


def test_parite_temps_reel_et_sql(tmp_path, rows):
    assert len(rows) > 1000 and any(r.is_fraud for r in rows)
    offline = _offline(tmp_path, rows)
    store = OnlineFeatureStore()
    online = pd.DataFrame([store.score_and_record(r.tx, r.profile, r.error) for r in rows])

    for column in VELOCITY + CONTEXT:
        expected = pd.to_numeric(offline[column], errors="coerce").astype("float64")
        actual = pd.to_numeric(online[column], errors="coerce").astype("float64")
        assert (expected.isna() == actual.isna()).all(), f"{column} : NULL differents"
        mask = expected.notna()
        assert actual[mask].to_numpy() == pytest.approx(expected[mask].to_numpy(), rel=1e-6,
                                                        abs=1e-6), column


def test_aucune_fuite_du_futur(rows):
    """La feature d'une transaction ne change pas quand on ajoute des transactions apres."""
    store, first = OnlineFeatureStore(), {}
    for i, r in enumerate(rows[:300]):
        first[i] = store.score_and_record(r.tx, r.profile, r.error)
    replay = OnlineFeatureStore()
    for i, r in enumerate(rows[:150]):
        assert replay.score_and_record(r.tx, r.profile, r.error) == first[i]


PROFILE = Profile(1990, 33.57, -7.59, 120000, 0, 700, 20000, "debit", "visa", True, date(2020, 1, 1))


def _tx(ts, amount=100.0, **kw):
    base = dict(ts=ts, user_id="u", card_id="c", amount=amount, channel="chip", mcc=5411,
                merchant_id="m1", merchant_country="Morocco", merchant_lat=33.57,
                merchant_lon=-7.59)
    return Tx(**{**base, **kw})


def test_vitesse_impossible_et_nouveaute():
    store = OnlineFeatureStore()
    store.record(_tx(datetime(2026, 5, 1, 10, 0)))
    f = store.compute(_tx(datetime(2026, 5, 1, 10, 30), merchant_id="m2",
                          merchant_country="Russia", merchant_lat=55.75, merchant_lon=37.62),
                      PROFILE)
    assert f["country_new"] is True and f["merchant_new"] is True and f["mcc_new"] is False
    assert f["dist_prev_km"] == pytest.approx(haversine_km(33.57, -7.59, 55.75, 37.62))
    assert f["speed_kmh"] == pytest.approx(f["dist_prev_km"] / 0.5)
    assert f["n_tx_1h"] == 1 and f["secs_since_prev"] == 1800


def test_achat_en_ligne_sans_geographie():
    store = OnlineFeatureStore()
    store.record(_tx(datetime(2026, 5, 1, 10, 0)))
    f = store.compute(_tx(datetime(2026, 5, 1, 11, 0), channel="online", merchant_country=None,
                          merchant_lat=None, merchant_lon=None, geo_precision="online"), PROFILE)
    assert f["dist_home_km"] is None and f["speed_kmh"] is None and f["country_new"] is None


def test_refus_et_erreurs_comptent_dans_la_velocite():
    store = OnlineFeatureStore()
    store.record(_tx(datetime(2026, 5, 1, 10, 0)), error=True)
    store.record(_tx(datetime(2026, 5, 1, 10, 1)), error=False)
    f = store.compute(_tx(datetime(2026, 5, 1, 10, 2)), PROFILE)
    assert f["n_tx_1h"] == 2 and f["n_err_24h"] == 1 and f["amt_sum_1h"] == 200.0
    assert f["amt_ratio_avg_90d"] == 1.0 and f["amt_zscore_90d"] is None   # ecart-type nul
