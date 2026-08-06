import sys
import os

# Add root, scanner, and function directories to Python path
root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, root_dir)
sys.path.insert(0, os.path.join(root_dir, "scanner"))
sys.path.insert(0, os.path.join(root_dir, "function"))
