#!/bin/bash

git clone https://github.com/awolosewicz/fabrictestbed-extensions.git
cd fabrictestbed-extensions
git pull
git switch crinkle-stable
cd ..
pip install -e fabrictestbed-extensions