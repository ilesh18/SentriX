import json
import httpx

BACKEND_URL = "http://127.0.0.1:8001/api/v1"
PROXY_URL = "http://127.0.0.1:8081"


def main() -> None:
    client = httpx.Client(timeout=60.0)

    health = client.get(f"{BACKEND_URL}/health").status_code
    policies_before = client.get(f"{PROXY_URL}/policies").json()
    admin_baseline = client.get(f"{PROXY_URL}/admin").status_code
    login_baseline = [client.post(f"{PROXY_URL}/login").status_code for _ in range(4)]

    sim = client.post(
        f"{BACKEND_URL}/command-centre/simulate",
        json={
            "target_url": "http://reverse-proxy:8081",
            "authorized": True,
            "defender_approved": False,
        },
    ).json()
    sim_id = sim["simulation_id"]

    approved = client.post(
        f"{BACKEND_URL}/command-centre/simulations/{sim_id}/defender/approve?approve=true"
    ).json()

    policies_active = client.get(f"{PROXY_URL}/policies").json()
    admin_after_approve = client.get(f"{PROXY_URL}/admin").status_code
    login_after_approve = [client.post(f"{PROXY_URL}/login").status_code for _ in range(5)]

    rolled_back = client.post(
        f"{BACKEND_URL}/command-centre/simulations/{sim_id}/defender/approve?approve=false"
    ).json()
    policies_after_rb = client.get(f"{PROXY_URL}/policies").json()
    admin_after_rb = client.get(f"{PROXY_URL}/admin").status_code

    print(
        json.dumps(
            {
                "backend_health": health,
                "policies_before_count": len(policies_before),
                "admin_baseline": admin_baseline,
                "login_baseline": login_baseline,
                "sim_id": sim_id,
                "defender_before_approve": sim.get("agent_statuses", {}).get("defender"),
                "approved_actions": [
                    {
                        "action_id": a.get("action_id"),
                        "action_type": a.get("action_type"),
                        "endpoint": a.get("target_endpoint"),
                        "verification_status": a.get("verification_status"),
                        "verification_http_status": a.get("verification_http_status"),
                    }
                    for a in approved.get("defender_outcome", {}).get("actions", [])
                ],
                "policies_active_count": len(policies_active),
                "admin_after_approve": admin_after_approve,
                "login_after_approve": login_after_approve,
                "defender_after_rollback": rolled_back.get("defender_outcome", {}).get("status"),
                "policies_after_rollback_count": len(policies_after_rb),
                "admin_after_rollback": admin_after_rb,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
