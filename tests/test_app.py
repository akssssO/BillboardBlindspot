import unittest, tempfile, pathlib, importlib.util, os
spec=importlib.util.spec_from_file_location("bbapp",pathlib.Path(__file__).parents[1]/"app.py")
app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
class SmokeTests(unittest.TestCase):
    def setUp(self):
        self.old=app.DB
        self.tmp=pathlib.Path(tempfile.mkdtemp())/"test.db"
        app.DB=self.tmp
        app.init_db(reset=True)
    def tearDown(self):
        app.DB=self.old
    def test_health(self):
        self.assertTrue(app.api("GET","/api/health",{})["ok"])
    def test_seed_data(self):
        self.assertEqual(len(app.api("GET","/api/billboards",{})),6)
        self.assertEqual(len(app.api("GET","/api/assets",{})),4)
    def test_sha256(self):
        self.assertEqual(app.digest("abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    def test_creative_scenario(self):
        out=app.api("POST","/api/scenarios/creative",{})
        self.assertEqual(out["result"]["incident"]["severity"],"Critical")
        self.assertEqual(app.one("SELECT status FROM assets WHERE id='AST-204'")["status"],"Modified")
    def test_reset(self):
        app.api("POST","/api/scenarios/identity",{})
        app.api("POST","/api/reset",{})
        self.assertEqual(app.one("SELECT status FROM billboards WHERE id='BB-NYC-001'")["status"],"Online")
    def test_digest_verification_tracks_mismatch(self):
        app.api("POST","/api/scenarios/creative",{})
        result=app.api("POST","/api/verify",{"asset_id":"AST-204"})
        self.assertFalse(result["matches"])
        self.assertEqual(result["status"],"Modified")
        trace=app.api("GET","/api/supply-chain/AST-204",{})
        self.assertEqual(trace["stages"][2]["state"],"Review")
    def test_schedule_approval_is_recorded(self):
        result=app.api("POST","/api/schedules/authorize",{"schedule_id":"SCH-404"})
        self.assertEqual(result["approved"],1)
        self.assertEqual(app.api("GET","/api/dashboard",{})["schedule_exceptions"],0)
    def test_empty_database_bootstraps_on_api_request(self):
        with app.connect() as c:
            for table in ("events","incidents","assets","billboards","schedules","findings"):
                c.execute(f"DROP TABLE IF EXISTS {table}")
        data=app.api("GET","/api/dashboard",{})
        self.assertEqual(data["billboards"],6)
        self.assertEqual(data["verified_assets"],3)
    def test_all_scenarios_and_report_work_from_clean_baseline(self):
        for scenario in ("creative","schedule","identity","firmware"):
            app.api("POST","/api/reset",{})
            result=app.api("POST",f"/api/scenarios/{scenario}",{})
            self.assertEqual(result["dashboard"]["open_incidents"],1)
            self.assertTrue(result["result"]["agents"])
        report=app.api("POST","/api/report",{})
        self.assertEqual(report["open_incidents"],1)
        self.assertTrue(report["report_id"].startswith("RPT-"))
    def test_all_intelligence_pages_return_seeded_records(self):
        self.assertEqual(len(app.api("GET","/api/billboards",{})),6)
        self.assertEqual(len(app.api("GET","/api/assets",{})),4)
        self.assertEqual(len(app.api("GET","/api/schedules",{})),4)
        self.assertEqual(len(app.api("GET","/api/findings",{})),5)
        self.assertEqual(len(app.api("GET","/api/agents",{})),6)
        self.assertEqual(len(app.api("GET","/api/supply-chain/AST-204",{})["stages"]),6)
        self.assertEqual(app.api("GET","/api/behaviour",{})["controllers"],6)
if __name__ == "__main__":
    unittest.main()
