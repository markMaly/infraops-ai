"""Authenticated dependency questions answered from the stored graph."""
import sqlite3


def dependency_chat_answer(msg, session="legacy", incident=False, resolver_stage=None):
	"""Answer dependency questions from the stored graph before the model path."""
	text=str(msg or '')
	folded=text.lower()
	markers=('závis','zavis','vypnem','vypadne','switchi','redundant','záloh','zaloh','najkritickej','spôsobilo','sposobilo','zmenilo','nevykonala','starlink')
	if (not incident) and 'dependency_nl_answer' in globals() and any(marker in folded for marker in markers):
		try:
			graph=dependency_graph_load(DB) if 'dependency_graph_load' in globals() else {'nodes':[],'edges':[]}
			answer=dependency_nl_answer(text,graph,None)
			unknown='Na túto otázku nemám overený vzťah v grafe. Nič nedomýšľam.'
			if answer.get('clarification_required') or answer.get('answer_sk')!=unknown or not graph.get('nodes'):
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

