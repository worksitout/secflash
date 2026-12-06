"""The build check: reading a mobile build file (APK or IPA) the owner uploaded. run.py is the
job; apk.py and ipa.py read each platform's settings; readable.py makes the tree of text and
strings; decompile.py has jadx turn an Android build's compiled code back into source for it;
finds.py looks for keys and addresses in it. Nothing from a build is ever run.
Uses: worker.jobs.uploads, androguard (axml.py only), jadx on Java (decompile.py only, a
separate program). Used by: worker.jobs (handlers).
"""
