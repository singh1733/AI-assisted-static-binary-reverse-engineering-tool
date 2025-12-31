import r2pipe
import json
from collections import Counter
import math
import ollama


def extract_opcodes(ops):
    opcodes = []
    for op in ops:
        if "opcode" in op:
            opcode = op["opcode"].split()[0]
            opcodes.append(opcode)
    return Counter(opcodes)


def calculate_entropy(byte_sequence):
    if not byte_sequence:
        return 0.0

    freq = Counter(byte_sequence)
    total = len(byte_sequence)

    entropy = 0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)

    return round(entropy, 3)


SUSPICIOUS_APIS = [
    "VirtualAlloc",
    "CreateRemoteThread",
    "WriteProcessMemory",
    "execve",
    "fork",
    "system",
]


def build_function_summary(func_info):
    return {
        "function_name": func_info["name"],
        "size": func_info["size"],
        "entropy": func_info["entropy"],
        "top_opcodes": dict(func_info["opcode_histogram"].most_common(5)),
        "suspicious_apis": func_info["suspicious_apis"],
        "suspicion_score": func_info["suspicion_score"],
    }


def build_prompt(summary):
    prompt = f"""
You are a binary reverse engineering assistant.

Analyze the following function characteristics and explain what the function likely does.

Function name: {summary['function_name']}
Function size: {summary['size']} bytes
Entropy: {summary['entropy']}
Top opcodes: {summary['top_opcodes']}
Suspicious API calls: {summary['suspicious_apis']}
Suspicion score: {summary['suspicion_score']}

Explain the function’s behavior in simple terms and note if anything looks suspicious.
"""
    return prompt


def llm_response(prompt):
    response = ollama.chat(
        model="mistral",
        messages=[
            {
                "role": "system",
                "content": "You are a binary reverse engineering assistant.",
            },
            {"role": "user", "content": prompt},
        ],
    )
    return response["message"]["content"]


r2 = r2pipe.open("hello")

# run analysis
r2.cmd("aaa")

# get functions as JSON
functions = r2.cmdj("aflj")
r2.cmd("e bin.relocs.apply=true")

output = []

for f in functions:
    func_info = {"name": f["name"], "address": hex(f["addr"]), "size": f["size"]}
    instructions = r2.cmdj(f"pdfj @{f['name']}")

    strings = r2.cmdj("izj")

    # just get the first 10 for learning structure
    func_info["instructions"] = instructions["ops"][:10]

    func_info["strings"] = strings

    # opcode extraction
    ops = instructions["ops"]
    opcode_histogram = extract_opcodes(ops)
    func_info["opcode_histogram"] = opcode_histogram

    # entropy calculation
    byte_sequence = []
    for op in ops:
        if "bytes" in op:
            byte_sequence.extend(bytes.fromhex(op["bytes"]))
    func_info["entropy"] = calculate_entropy(byte_sequence)

    # mark any suspicious API calls
    found_suspicious = []
    for s in strings:
        for api in SUSPICIOUS_APIS:
            if api in s.get("string", ""):
                found_suspicious.append(api)
    func_info["suspicious_apis"] = list(set(found_suspicious))

    # simple overall; scoring for suspicion
    score = 0
    if func_info["entropy"] > 5.5:
        score += 2
    if len(func_info["suspicious_apis"]) > 0:
        score += 3
    if func_info["size"] > 200:
        score += 1
    func_info["suspicion_score"] = score

    # set up for LLM
    summary = build_function_summary(func_info)
    prompt = build_prompt(summary)

    # use LLM for explanation of code
    prompt = build_prompt(summary)
    explanation = llm_response(prompt)
    func_info["llm_explanation"] = explanation

    func_info["llm_prompt"] = prompt
    func_info["llm_explanation"] = explanation

    output.append(func_info)


with open("functions.json", "w") as f:
    json.dump(output, f, indent=2)

print("Saved functions.json")
