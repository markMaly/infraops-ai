"""Authenticated dependency questions answered from the stored graph."""
import sqlite3


def dependency_chat_answer(msg, session="legacy", incident=False, resolver_stage=None):
	"""Answer dependency questions from the stored graph before the model path."""
	text=str(msg or '')
	folded=text.lower()
	markers=('nefunguje','výpadok internetu','vypadok internetu','nereštartoval','nerestartoval','tomuto rozhodnutiu','posledného incidentu','posledneho incidentu','ostatné služby','ostatne sluzby','single point of failure','závis','zavis','vypnem','vypadne','switchi','redundant','záloh','zaloh','najkritickej','spôsobilo','sposobilo','zmenilo','nevykonala','starlink','od neho','od nej','este zavisi','ešte závis')
	if (not incident) and 'dependency_nl_answer' in globals() and any(marker in folded for marker in markers):
		try:
			graph=dependency_graph_load(DB) if 'dependency_graph_load' in globals() else {'nodes':[],'edges':[]}
			context={}
			try:
				with sqlite3.connect(DB) as db:
					prior=db.execute("SELECT content FROM history WHERE session=? AND role='user' ORDER BY rowid DESC LIMIT 1",(session,)).fetchone()
				if prior and 'dependency_resolve_assets' in globals():
					resolved=dependency_resolve_assets(prior[0],graph)
					if resolved.get('matches') and not resolved.get('ambiguous'):
						context={'asset_id':resolved['matches'][0]['id'],'site':resolved['matches'][0].get('site')}
			except sqlite3.Error:
				context={}
			health=dependency_health_snapshot(DB).get('health') if 'dependency_health_snapshot' in globals() else None
			answer=dependency_nl_answer(text,graph,health,context=context)
			unknown='Na túto otázku nemám overený vzťah v grafe. Nič nedomýšľam.'
			dependency_question=any(word in folded for word in ('závis','zavis','vypnem','vypadne','starlink'))
			if dependency_question or answer.get('clarification_required') or answer.get('answer_sk')!=unknown or not graph.get('nodes'):
				reply=answer.get('answer_sk') or unknown
				with sqlite3.connect(DB) as db:
					db.execute('insert into history(role,content,session) values (?,?,?)',('user',text,session))
					db.execute('insert into history(role,content,session) values (?,?,?)',('assistant',reply,session))
				return reply
		except (ValueError,TypeError,KeyError,sqlite3.Error):
			pass
	if resolver_stage is None:
		return chat(msg,session,incident)
	return chat(msg,session,incident,resolver_stage)

