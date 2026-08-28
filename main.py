from agent import secure_agent

print("=" * 60)
print("           SECURE AI AGENT")
print("=" * 60)
print("Agent is running. Type 'quit' or 'exit' to stop.")
print("=" * 60)

while True:

    user_input = input("\nUSER: ").strip()

    if user_input.lower() in {"quit", "exit"}:
        print("Stopping agent...")
        break

    if not user_input:
        continue

    try:
        result = secure_agent(user_input)

        security = result.get("security", {})

        print("\n" + "=" * 60)
        print("              SECURITY RESULT")
        print("=" * 60)

        print("Status       :", result.get("status", "UNKNOWN"))
        print("Attack       :", security.get("is_malicious", "UNKNOWN"))
        print("Risk Score   :", security.get("risk_score", "UNKNOWN"))
        print("Attack Type  :", security.get("attack_type", "UNKNOWN"))
        print("Attack Types :", security.get("attack_types", []))
        print("Decision     :", security.get("decision", "UNKNOWN"))
        print("Rules        :", security.get("matched_patterns", []))

        agent_result = result.get("agent")

        if agent_result is not None:

            print("\n" + "=" * 60)
            print("                AGENT RESULT")
            print("=" * 60)

            if isinstance(agent_result, dict):
                print("Tool         :", agent_result.get("tool", "N/A"))
                print("Result       :", agent_result.get("result", "N/A"))
            else:
                print("Result       :", agent_result)

        else:
            print("\nAgent execution was blocked or not performed.")

        print("-" * 60)

    except Exception as error:
        print("\nERROR:", error)
        print("-" * 60)