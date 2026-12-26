"""Readable card fields. Never use nested content as attachment evidence."""
import re
from defusedxml import ElementTree as XML


_FIELDS = set('title des desc digest nickname displayname sourcename sourcedisplayname '
              'datatitle datadesc content text announcement textannouncement pagetitle pagedesc '
              'appname filename summary title_v2'.split())
_NESTED = {'recorditem', 'recordxml', 'content', 'announcement', 'datadesc', 'refermsg'}
_ROOT = re.compile(r'<(?:msg|appmsg|recordinfo|recordxml|sysmsg|dataitem|datalist|group_notice_item)\b')
_LABELS = {'87':'群公告', '19':'合并转发', '33':'小程序', '36':'小程序', '57':'引用', '5':'链接／文章', '6':'文件'}


def parse(text):
    # Some desktop envelopes wrap an entire XML document inside <msg>.
    text=re.sub(r'^<msg>\s*<\?xml\s+[^?]*\?>','<msg>',text,count=1)
    return XML.fromstring(text,forbid_dtd=True)


def project(body):
    if not body or len(body)>4*1024**2:
        return ''
    result=[]

    def visit(text,depth):
        start=_ROOT.search(text)
        if not start or depth>5:
            return False
        try:
            root=parse(text[start.start():])
        except (ValueError,XML.ParseError):
            return False
        for node in root.iter():
            tag=node.tag.rsplit('}',1)[-1].lower()
            value=(node.text or '').strip()
            if not value:
                continue
            if tag in _NESTED and visit(value,depth+1):
                continue
            if tag in _FIELDS and not _ROOT.search(value):
                result.append(value)
        return True

    visit(body,0)
    return '\n'.join(dict.fromkeys(result))


def annotate(row):
    try:
        kind=int(row.get('message_type'))
    except (ValueError,TypeError):
        return
    if kind & 0xffffffff in (49,10000,10002):
        text=project(row.get('body_text'))
        row['display_text']=text
        row['card_label']=_LABELS.get(str(kind>>32),'分享' if kind & 0xffffffff==49 else '系统')
        row['projection_status']='readable_fields' if text else 'raw_only'


def evidence(archive,row,query):
    # Same ASCII-only case folding as SQLite LIKE. Prefer a visible match
    # over an incidental XML metadata match, then the representative.
    pattern=re.compile(re.escape(query),re.ASCII|re.I)
    raw=None
    for ident,body_id,kind in archive._db.execute('''SELECT o.observation_id,o.body_text,o.message_type
            FROM message_link l JOIN observation_record o USING(observation_id)
            WHERE l.logical_id=? ORDER BY o.observation_id<>?,o.observation_id''',
            (row['logical_id'],row['representative_observation_id'])):
        if body_id is None:
            continue
        body=archive.pool.get_text(body_id)
        card={'body_text':body,'message_type':kind}
        annotate(card)
        visible=card.get('display_text',body if '<msg' not in body else '')
        match=pattern.search(visible)
        info=dict(observation_id=ident,is_representative=ident==row['representative_observation_id'])
        if match:
            return dict(info,field='readable',snippet=visible[max(0,match.start()-60):match.end()+60])
        if raw is None and pattern.search(body):
            raw=dict(info,field='raw_only',snippet=None)
    return raw
