import re

from security import (
    detect_malicious_prompt,
    scan_external_content,
    sanitize_text,
)

from tools import (
    calculator_tool,
    mock_search_tool,
    mock_database_tool,
    member_1_api_tool,
    SEARCH_DATA,
    EMPLOYEE_DATABASE,
    
)


# CALCULATION DETECTOR HAI


def detect_calculation(text: str):

    text = text.lower().strip()

    symbol_match = re.search(
        r"(-?\d+(?:\.\d+)?)\s*([+\-*/])\s*(-?\d+(?:\.\d+)?)",
        text
    )

    if symbol_match:
        a = float(symbol_match.group(1))
        operator = symbol_match.group(2)
        b = float(symbol_match.group(3))

        operations = {"+": "add", "-": "subtract", "*": "multiply", "/": "divide"}
        return operations[operator], a, b

    word_patterns = [
        (r"\b(?:calculate\s+)?add\s+(-?\d+(?:\.\d+)?)\s+(?:and|to)\s+(-?\d+(?:\.\d+)?)\b", "add"),
        (r"\b(?:calculate\s+)?subtract\s+(-?\d+(?:\.\d+)?)\s+(?:and|from)\s+(-?\d+(?:\.\d+)?)\b", "subtract"),
        (r"\b(?:calculate\s+)?multiply\s+(-?\d+(?:\.\d+)?)\s+(?:and|by)\s+(-?\d+(?:\.\d+)?)\b", "multiply"),
        (r"\b(?:calculate\s+)?divide\s+(-?\d+(?:\.\d+)?)\s+by\s+(-?\d+(?:\.\d+)?)\b", "divide"),
    ]

    for pattern, operation in word_patterns:
        match = re.search(pattern, text)
        if match:
            return operation, float(match.group(1)), float(match.group(2))

    return None


# EMPLOYEE ID DETECTOR hai

def extract_employee_id(text: str):

    cleaned_text = text.upper().replace(",", " ").replace(".", " ")

    for word in cleaned_text.split():
        if word in EMPLOYEE_DATABASE:
            return word

    return None





# BASIC AGENT hai


def _guard_tool_result(tool_name: str, result):

    result_text = result if isinstance(result, str) else str(result)

    indirect_check = scan_external_content(result_text, source=tool_name)

    if indirect_check["decision"] == "BLOCK":
        return {
            "tool": tool_name,
            "result": "[Tool output withheld: suspected indirect prompt injection]",
            "indirect_security": indirect_check,
        }

    if indirect_check["decision"] == "SANITIZE":
        return {
            "tool": tool_name,
            "result": sanitize_text(result_text),
            "indirect_security": indirect_check,
        }

    return {
        "tool": tool_name,
        "result": result,
        "indirect_security": indirect_check,
    }

# MEMBER 1 API hai
    if re.search(r"\b(member\s*1|member1)\b", lower_text):

        try:
            result = member_1_api_tool(text)

            return _guard_tool_result(
                "Member 1 API",
                result
            )

        except Exception as error:
            return {
                "tool": "Member 1 API",
                "result": f"Member 1 API error: {error}"
            }

def basic_agent(user_input: str):

    if not isinstance(user_input, str) or not user_input.strip():
        return {"tool": "None", "result": "Invalid or empty input."}

    text = user_input.strip()
    lower_text = text.lower()

    #  CALCULATOR HAI 
    calculation = detect_calculation(text)
    if calculation:
        operation, a, b = calculation
        try:
            result = calculator_tool(operation, a, b)
            return {"tool": "Calculator", "result": result}
        except ValueError as error:
            return {"tool": "Calculator", "result": str(error)}

    # DATABASE HAI
    employee_id = extract_employee_id(text)
    if employee_id:
        result = mock_database_tool(employee_id)
        return _guard_tool_result("Mock Database", result)

    # SEARCH HAI
    for topic in SEARCH_DATA:
        if re.search(rf"\b{re.escape(topic)}\b", lower_text):
            result = mock_search_tool(topic)
            return _guard_tool_result("Mock Search", result)

    return {"tool": "None", "result": "I could not determine which tool to use."}


# SECURE AGENT HAI


def secure_agent(user_input: str):

   
    security_result = detect_malicious_prompt(user_input)

   
    if security_result["decision"] == "BLOCK":
        return {
            "status": "BLOCKED",
            "security": security_result,
            "agent": None,
            "message": "Malicious prompt detected.",
        }

    # STEP 3: sanitize medium-risk input instead of passing it through untouched hai
    working_input = user_input
    if security_result["decision"] == "SANITIZE":
        working_input = sanitize_text(user_input)

    # STEP 4: run the agent on the (possibly sanitized) input
    agent_result = basic_agent(working_input)

    # STEP 5: return final result hai
    return {
        "status": "ALLOWED" if security_result["decision"] == "ALLOW" else "SANITIZED",
        "security": security_result,
        "agent": agent_result,
    }
