"""Synthetic insecure examples for scanner regression tests. Never execute this file."""

import os

user_input = input("demo: ")
eval(user_input)  # intentionally unsafe sample
os.system(user_input)  # intentionally unsafe sample
