# AI usage: dsc26-cyb-w06

Keep the three headings below exactly as they are. The grader stops and scores 0 if this file is
missing or any of the three headings is missing. It does not score what you write; your Track
Mentor reads it, and the W8 defence can ask about it.

## Tools
Claude (Chat): Helped me understand the task and assisted me in writing some parts of the code.

## What AI got wrong
The code instructions were not very clear, and some functions ended up in the wrong place inside parse_model_output. I had to fix the code order myself.

## In my own words
1. It removes external communication, so a malicious image URL cannot leak Hisn tenants' private alert data.

2. An injection attempt signals an attack; raising severity in code stops the model from downplaying it, while a warning can be ignored.


