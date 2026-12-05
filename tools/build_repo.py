import os
import re
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.join(ROOT, 'repo')

DOCS = os.path.join(ROOT, 'docs')
ASSETS = os.path.join(ROOT, 'report_assets')
TOOLS = os.path.join(ROOT, 'tools')

ASSET_FILES = ['avatars_108.png', 'icons_128.png', 'icons_93.png',
               'loading_anim.gif', 'font_metadata.txt']
TOOL_FILES = ['unpack.sh', 'README.md', 'funcs.py', 'strrefs.py', 'calls.py', 'rdgraph.py',
              'callsite.py', 'graphstat.py', 'refscan.py', 'report_assets.py', 'fontmeta.py',
              'pngscan.py', 'phdr.py', 'elfinfo.py', 'elfinfo2.py', 'strings.py', 'strings8.py',
              'entropy.py', 'mapclass.py', 'hexprobe.py', 'zipfind.py', 'bytesearch.py',
              'make_assets.py', 'parsecjkfont.py', 'kw.py', 'kws.py', 'build_repo.py']


def relink(text):
    return re.sub(r'\]\((?!/)(?!#)([^)]+\.md)\)', r'](docs/\1)', text)


def main():
    if not os.path.isdir(REPO):
        os.makedirs(REPO)
    for sub in ('docs', 'assets', 'tools'):
        path = os.path.join(REPO, sub)
        if os.path.isdir(path):
            shutil.rmtree(path)
        os.makedirs(path)
    os.makedirs(os.path.join(REPO, 'samples'), exist_ok=True)
    sample = os.path.join(ROOT, 'Nian_3.0-16.sh')
    if os.path.exists(sample):
        shutil.copy2(sample, os.path.join(REPO, 'samples', 'Nian_3.0-16.sh'))

    for name in sorted(os.listdir(DOCS)):
        if name.endswith('.md'):
            shutil.copy2(os.path.join(DOCS, name), os.path.join(REPO, 'docs', name))

    for name in ASSET_FILES:
        src = os.path.join(ASSETS, name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(REPO, 'assets', name))

    for name in TOOL_FILES:
        src = os.path.join(TOOLS, name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(REPO, 'tools', name))

    readme = open(os.path.join(DOCS, 'README.md'), encoding='utf-8').read()
    readme = relink(readme)
    open(os.path.join(REPO, 'README.md'), 'w', encoding='utf-8').write(readme)
    print('repo staged at', REPO)


if __name__ == '__main__':
    main()
