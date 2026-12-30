"""Evidence-backed dependency questions."""
from resolver.domain.dependencies.evaluation import (
    _adjacency,
    dependency_impact,
    dependency_redundancy,
    dependency_spof,
)
from resolver.domain.dependencies.model import canonical_confidence

def _fold_text(value):
    table = str.maketrans("áäčďéíĺľňóôŕšťúýžÁÄČĎÉÍĹĽŇÓÔŔŠŤÚÝŽ", "aacdeillnoorstuyzaacdeillnoorstuyz")
    return str(value or "").translate(table).lower()

def dependency_resolve_assets(question, graph, site=None):
    graph = graph if isinstance(graph, dict) else {"nodes": []}
    folded = _fold_text(question)
    exact, partial = [], []
    for node in graph.get("nodes") or []:
        if site and node.get("site") not in (site, None, ""):
            continue
        names = [node.get("id"), node.get("label"), *(node.get("aliases") or [])]
        labels = [_fold_text(name) for name in names if name]
        tokens = set(folded.replace("?", " ").replace(",", " ").split())
        if any(label and label in tokens for label in labels):
            exact.append(node)
        elif any(label and len(label) >= 3 and label in folded for label in labels):
            partial.append(node)
    chosen = exact or []
    if not chosen and len(partial) == 1:
        chosen = partial
    unique = []
    seen = set()
    for node in chosen or partial:
        if node["id"] not in seen:
            unique.append(node)
            seen.add(node["id"])
    ambiguous = len({(node.get("label") or node["id"]).split(":")[-1] for node in unique}) < len(unique) or (not exact and len(partial) > 1)
    if len(unique) > 1 and len({node.get("site") for node in unique}) > 1:
        ambiguous = True
    return {"matches": unique, "ambiguous": ambiguous and len(unique) > 1, "exact": bool(exact)}

def dependency_nl_answer(question, graph, health=None, now=None, provider_available=True, context=None):
    text = str(question or "")
    folded = _fold_text(text)
    graph = graph if isinstance(graph, dict) else {"nodes": [], "edges": []}
    context = context if isinstance(context, dict) else {}
    answer = {
        "question": text,
        "answer_sk": "Na túto otázku nemám overený vzťah v grafe. Nič nedomýšľam.",
        "path": [],
        "evidence": [],
        "confidence": "UNVERIFIED",
        "missing": [],
        "recommendation": "Doplňte enrollment alebo potvrďte vzťah.",
        "map": "/dependency-intelligence",
        "invented": False,
        "authority": "none",
        "provider_available": bool(provider_available),
        "clarification_required": False,
    }
    if not provider_available:
        answer["recommendation"] = "AI provider nie je dostupný. Odpoveď ostáva deterministická z uloženého grafu."
    resolved = dependency_resolve_assets(text, graph)
    follow_up = any(word in folded for word in ("od neho", "od nej", "este zavisi", "co este"))
    if context.get("asset_id") and not resolved["matches"] and follow_up:
        resolved = {"matches": [node for node in graph.get("nodes") or [] if node.get("id") == context.get("asset_id")], "ambiguous": False, "exact": True}
    if resolved["ambiguous"]:
        options = ["%s (%s)" % (node.get("label") or node["id"], node.get("site") or "legacy") for node in resolved["matches"]]
        answer.update(answer_sk="Našla som viac zariadení: %s. Upresnite lokalitu alebo presný názov." % ", ".join(options), clarification_required=True, evidence=options, confidence="UNVERIFIED")
        return answer
    target = resolved["matches"][0]["id"] if resolved["matches"] else None
    children, parents, _groups = _adjacency(graph)
    if any(word in folded for word in ("od neho", "od nej", "este zavisi", "co este", "zavisi od", "zavisi od")) or "zavisi od" in folded:
        subject = target or context.get("asset_id")
        if subject:
            dependents = [edge["source"] for edge in graph.get("edges") or [] if edge.get("target") == subject]
            answer.update(
                answer_sk="Od %s podla overeneho grafu zavisi: %s." % (subject, ", ".join(dependents) or "ziadna dalsia sluzba"),
                path=dependents,
                evidence=dependents,
                confidence="OBSERVED" if dependents else "UNVERIFIED",
            )
    elif any(word in folded for word in ("zavisi", "na com zavisi")):
        if target:
            deps = parents.get(target, [])
            confirmed = [edge["target"] for edge in deps if canonical_confidence(edge.get("confidence")) == "CONFIRMED"]
            observed = [edge["target"] for edge in deps if canonical_confidence(edge.get("confidence")) != "CONFIRMED"]
            answer.update(
                answer_sk="%s ma potvrdene zavislosti: %s. Pozorovane alebo nepotvrdene: %s." % (target, ", ".join(confirmed) or "ziadne", ", ".join(observed) or "ziadne"),
                path=confirmed,
                evidence=deps,
                confidence="CONFIRMED" if confirmed and not observed else "OBSERVED" if deps else "UNVERIFIED",
                map="/dependency-intelligence?asset=" + target,
            )
    elif "najkritickej" in folded or "spof" in folded:
        findings = dependency_spof(graph)["findings"]
        answer.update(answer_sk="Najkritickejsie overene prvky: %s." % (", ".join(row["component"] for row in findings[:5]) or "ziadne z overeneho grafu"), evidence=findings[:5], confidence="OBSERVED" if findings else "UNVERIFIED")
    elif any(word in folded for word in ("vypnem", "vypadne", "vypadku", "restart", "prestane")):
        targets = [node["id"] for node in resolved["matches"]] or ([target] if target else [])
        if "starlink" in folded and "5g" in folded:
            targets = [node["id"] for node in graph.get("nodes") or [] if _fold_text(node.get("label") or node["id"]) in ("starlink", "5g", "lte")]
        if targets:
            impact = dependency_impact(graph, targets, health, now)
            answer.update(answer_sk="Pri vypadku %s su dotknute: %s. Nezname: %s." % (", ".join(targets), ", ".join(impact["directly_affected"] + impact["indirectly_affected"]) or "ziadne overene sluzby", ", ".join(impact["unknown_impact"]) or "ziadne"), path=impact["directly_affected"], evidence=impact, confidence="OBSERVED")
    elif "na tomto switchi" in folded or "na switchi" in folded or "bezia na" in folded or "bezi na" in folded:
        if target:
            hosted = [edge["source"] for edge in graph.get("edges") or [] if edge.get("target") == target and edge.get("rel_type") in ("HOSTED_ON", "CONNECTED_TO", "RUNS_ON")]
            answer.update(answer_sk="Na %s su podla grafu: %s." % (target, ", ".join(hosted) or "ziadne overene zariadenia"), path=hosted, evidence=hosted, confidence="OBSERVED" if hosted else "UNVERIFIED")
    elif "redundant" in folded or "zaloh" in folded:
        subject = target or next((node["id"] for node in graph.get("nodes") or [] if "dns" in _fold_text(node.get("label") or node["id"])), None)
        if subject:
            red = dependency_redundancy(graph, subject, health, now)
            answer.update(answer_sk="Redundancia %s je %s. Nakonfigurovana zaloha sa nepovazuje za funkcnu bez aktualneho dokazu." % (subject, red["state"]), evidence=red, confidence="OBSERVED" if red["state"] != "UNKNOWN_IMPACT" else "UNVERIFIED")
    elif "sposobilo" in folded or "posledny vypadok" in folded:
        answer.update(answer_sk="Posledny vypadok viem vysvetlit len z ulozenych incidentov a korelacii. Bez tych dokazov pricinu nepotvrdzujem.", confidence="UNVERIFIED", missing=["incident_history"])
    elif "zmenilo" in folded:
        answer.update(answer_sk="Zmeny infrastruktury citam z ulozenych snapshotov. Ak snapshot chyba, zmenu nevymyslam.", confidence="UNVERIFIED", missing=["change_history"])
    elif "nemaju zaloh" in folded or "bez zalohy" in folded:
        missing_backup = []
        for node in graph.get("nodes") or []:
            if node.get("node_type") == "APPLICATION" and not any(edge.get("source") == node["id"] and edge.get("rel_type") == "BACKED_UP_BY" for edge in graph.get("edges") or []):
                missing_backup.append(node["id"])
        answer.update(answer_sk="Sluzby bez evidovanej zalohy: %s." % (", ".join(missing_backup) or "v grafe som nenasla takuto sluzbu"), evidence=missing_backup, confidence="OBSERVED" if graph.get("nodes") else "UNVERIFIED")
    elif "preco" in folded and "oprav" in folded:
        answer.update(answer_sk="Opravu nevykonam, ak ju blokuje opravnenie, predchadzajuce zlyhanie, karantena alebo nadradena zavislost. Konkretny dovod je v rozhodnuti incidentu.", confidence="OBSERVED")
    if not graph.get("nodes"):
        answer["missing"] = ["graph_empty"]
    return answer
