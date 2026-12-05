"""Импорт Golden-стратегий igareck/anti-dpi-for-russia (GPL-3.0) в src-tauri/addons/igareck.

Запуск: py -I scripts/import-igareck-golden.py <папка с распакованным репозиторием>

- Из каталога linux/data/catalogue.json берутся стратегии семейств Golden:
  номер, семейство, цепочка, способ обмана (TS/MD5/SEQ), аргументы и --lua-init.
- Рядом кладётся защита ActualTLS (linux/data/actual_tls_guard.lua): нужна
  стратегиям с fake:blob=reasm_data:tls_mod=….
Файлы встраиваются в exe (src/srvdpi.rs), руками их не править.
"""
import json, pathlib, sys

SRC = pathlib.Path(sys.argv[1])
DST = pathlib.Path(__file__).resolve().parent.parent / 'src-tauri' / 'addons' / 'igareck'
DST.mkdir(parents=True, exist_ok=True)

cat = json.loads((SRC / 'linux' / 'data' / 'catalogue.json').read_text(encoding='utf-8'))
families = {f['Number']: f['Name'] for f in cat['FamilyRows']}
rows = []
for r in cat['ProfileRows']:
    fam = families[r['Family']]
    if not fam.startswith('Golden'):
        continue
    rows.append({
        'n': r['Number'],
        'family': fam.removeprefix('Golden / '),
        'chain': r['Chain'],
        'kind': r['Processing'],
        'name': r['Name'],
        'args': r['Args'],
        'init': r['Init'],
    })
info = cat['CatalogueInfo']
out = {'source': 'igareck/anti-dpi-for-russia', 'version': info['Version'], 'strategies': rows}
(DST / 'golden.json').write_text(json.dumps(out, ensure_ascii=False, indent=1) + '\n', encoding='utf-8', newline='\n')
guard = (SRC / 'linux' / 'data' / 'actual_tls_guard.lua').read_text(encoding='utf-8').replace('\r\n', '\n')
(DST / 'actual-tls-guard.lua').write_text(guard, encoding='utf-8', newline='\n')
print(f'{len(rows)} Golden, каталог {info["Version"]}')
