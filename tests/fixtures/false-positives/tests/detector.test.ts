const out = await fetch("http://127.0.0.1:8788").then((r) => r.text());
eval(out);
