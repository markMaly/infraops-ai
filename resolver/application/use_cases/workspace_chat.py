"""Workspace-aware JARVIS chat. Never executes commands from chat text."""
import sqlite3
from contextlib import closing

from resolver.application.use_cases.impact_analysis import impact_analysis_simulate
from resolver.application.use_cases.incident_similarity import incident_similarity_match
from resolver.application.use_cases.jira_history import jira_history_search_local
from resolver.application.use_cases.operations_workspace import operations_workspace_summary
from resolver.application.use_cases.recurring_problems import recurring_problem_view
from resolver.domain.workspace.untrusted_input import workspace_text_contains_command

CHAT_MARKERS = (
    "čo sa pokazilo", "co sa pokazilo", "prečo nefunguje", "preco nefunguje",
    "ako sme to opravili", "stalo sa to už", "stalo sa to uz", "podobné problémy",
    "podobne problemy", "čo všetko závisí", "co vsetko zavisi", "prečo odporúčaš",
    "preco odporucas", "čo sa stane", "co sa stane", "opakujú", "opakuju",
    "ako prvé", "ako prve", "od včera", "od vcera", "what broke", "why is",
    "similar", "depend", "restart", "recommend", "first",
)


def workspace_chat_answer(msg, session="legacy", incident=False, resolver_stage=None, context=None, database=None, user_id="admin", environment="default"):
    text = str(msg or "")
    folded = text.lower()
    database = database or (DB if "DB" in globals() else None)
    context = context if isinstance(context, dict) else {}
    if workspace_text_contains_command(text):
        reply = "Jira and chat text are untrusted. I will not execute commands from this message."
        cards = [{"kind": "safety", "execution_authorized": False, "untrusted": True}]
        _store_history(database, session, text, reply)
        if (context or {}).get("return_cards"):
            return {"answer": reply, "reply": reply, "cards": cards, "execution_authorized": False}
        return reply
    handled = (not incident) and database and any(marker in folded for marker in CHAT_MARKERS)
    if handled:
        summary = operations_workspace_summary(database, user_id=user_id, environment=environment)
        cards = []
        reply = None
        if any(token in folded for token in ("pokazilo", "what broke", "prvé", "prve", "first")):
            top = summary.get("highest_priority") or {}
            reply = (
                "Najdôležitejší problém: " + str(top.get("title") or "žiadny otvorený incident")
                + ". Pravdepodobná príčina: " + str(top.get("probable_cause") or "neznáma")
                + ". Odporúčaná akcia: " + str(top.get("recommended_action") or "diagnostika") + "."
            )
            cards.append({"kind": "summary", "evidence": top, "recommended_actions": [top.get("recommended_action")]})
        elif any(token in folded for token in ("jira", "podobn", "similar", "predtým", "predtym", "už", "uz", "naposledy")):
            current = {
                "service": context.get("service") or ((summary.get("highest_priority") or {}).get("title")),
                "summary": text,
                "symptoms": text,
            }
            matches = incident_similarity_match(database, current)
            issues = jira_history_search_local(database, context.get("jira") or context.get("service") or "", limit=5, environment=environment, user_id=user_id)
            reply = "Podobné záznamy: " + str(len(matches.get("matches") or [])) + ". Jira index: " + str(len(issues)) + ". Uzavretý tiket nie je dôkaz overenej obnovy."
            cards.append({"kind": "history", "matches": matches.get("matches"), "jira": issues})
        elif any(token in folded for token in ("závis", "zavis", "depend", "reštart", "restart", "stane")):
            target = context.get("node") or context.get("service") or "dns"
            graph = dependency_graph_load(database) if "dependency_graph_load" in globals() else {"nodes": [], "edges": []}
            health = {}
            simulated = impact_analysis_simulate(graph, health, target, action="restart")
            reply = "Simulácia reštartu " + str(target) + " je predikcia, nie pozorovaný fakt. Závislé systémy: " + str(simulated["prediction"].get("dependents")) + "."
            cards.append({"kind": "impact", "observed": simulated["observed"], "prediction": simulated["prediction"]})
        elif any(token in folded for token in ("odporúč", "odporuc", "recommend")):
            ranking = summary.get("resolution") or {}
            top = (ranking.get("candidates") or [{}])[0]
            reply = "Odporúčanie: " + str(top.get("action")) + ". " + str(top.get("reasoning") or "") + " Historický úspech sám o sebe nepovoľuje vykonanie."
            cards.append({"kind": "recommendation", "candidate": top, "alternatives": (ranking.get("candidates") or [])[1:3]})
        elif any(token in folded for token in ("opakuj", "recurr")):
            problems = recurring_problem_view(database)
            reply = "Opakujúce sa problémy: " + str(len(problems.get("problems") or [])) + "."
            cards.append({"kind": "problems", "problems": problems.get("problems")})
        elif any(token in folded for token in ("včera", "vcera", "changed")):
            reply = "Zmeny beriem z časovej osi incidentov a závislostí. Chýbajúce dôkazy ostávajú neznáme."
            cards.append({"kind": "timeline"})
        else:
            top = summary.get("highest_priority") or {}
            reply = "Aktuálne otvorené incidenty: " + str(summary.get("active_incidents")) + ". " + str(top.get("title") or "")
            cards.append({"kind": "summary", "summary": summary.get("highest_priority")})
        _store_history(database, session, text, reply)
        if context.get("return_cards"):
            return {
                "answer": reply,
                "reply": reply,
                "cards": cards,
                "context": context,
                "execution_authorized": False,
                "decision_engine": "existing",
            }
        return reply
    if "dependency_chat_answer" in globals():
        answer = dependency_chat_answer(msg, session, incident, resolver_stage) if resolver_stage is not None else dependency_chat_answer(msg, session, incident)
        if (context or {}).get("return_cards"):
            text_answer = answer.get("answer") if isinstance(answer, dict) else answer
            return {"answer": text_answer, "reply": text_answer, "cards": [], "execution_authorized": False}
        return answer.get("answer") if isinstance(answer, dict) else answer
    if "chat" in globals():
        answer = chat(msg, session, incident) if resolver_stage is None else chat(msg, session, incident, resolver_stage)
        if (context or {}).get("return_cards"):
            return {"answer": answer, "reply": answer, "cards": [], "execution_authorized": False}
        return answer
    unavailable = "Chat is unavailable."
    if (context or {}).get("return_cards"):
        return {"answer": unavailable, "reply": unavailable, "cards": [], "execution_authorized": False}
    return unavailable


def _store_history(database, session, user_text, reply):
    if not database:
        return
    try:
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS history(role TEXT, content TEXT, session TEXT)")
            db.execute("INSERT INTO history(role,content,session) VALUES (?,?,?)", ("user", user_text, session))
            db.execute("INSERT INTO history(role,content,session) VALUES (?,?,?)", ("assistant", reply, session))
    except sqlite3.Error:
        pass
