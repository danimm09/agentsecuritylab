import os
import pickle
import subprocess

value = input()
exec(value)
os.system(value)
os.popen(value)
pickle.loads(value)
subprocess.run(value, shell=True)
