@echo off
chcp 65001 >nul
title Rawonix
py -m pip install -r requirements.txt
start "" pyw rawonzexe.py
