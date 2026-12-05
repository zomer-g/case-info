// העלאה עם מד התקדמות, אישור לפעולות הרסניות, והעתקת קישור. (CSP חוסם סקריפטים מוטמעים.)
document.addEventListener('submit', (ev) => {
  const btn = ev.submitter;
  if (btn && btn.dataset.confirm && !window.confirm(btn.dataset.confirm)) ev.preventDefault();
}, true);

document.addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-copy]');
  if (!b) return;
  const input = document.getElementById(b.dataset.copy);
  input.select();
  navigator.clipboard.writeText(input.value).then(() => { b.textContent = 'הועתק ✓'; });
});

const up = document.getElementById('upload');
if (up) {
  up.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const bar = up.querySelector('progress');
    const status = up.querySelector('.status');
    const button = up.querySelector('button');
    const data = new FormData(up);
    // השדות חייבים להגיע לפני הקובץ — השרת מאמת אותם לפני שהוא מתחיל להצפין.
    const file = data.get('file');
    data.delete('file');
    data.append('file', file);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', up.action);
    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      const pct = Math.round((e.loaded / e.total) * 100);
      bar.value = pct;
      status.textContent = pct < 100 ? `מעלה… ${pct}%` : 'מצפין ושומר…';
    };
    xhr.onload = () => {
      let r = {};
      try { r = JSON.parse(xhr.responseText); } catch { /* ignore */ }
      if (xhr.status === 200 && r.redirect) { window.location = r.redirect; return; }
      status.textContent = r.error || `ההעלאה נכשלה (${xhr.status})`;
      status.className = 'status err';
      button.disabled = false;
    };
    xhr.onerror = () => { status.textContent = 'החיבור נקטע'; status.className = 'status err'; button.disabled = false; };
    button.disabled = true;
    bar.hidden = false;
    status.className = 'status muted';
    xhr.send(data);
  });
}
