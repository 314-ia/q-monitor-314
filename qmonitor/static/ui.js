'use strict';
document.querySelectorAll('nav a').forEach(a=>{if(new URL(a.href).pathname===location.pathname)a.classList.add('active')});
document.querySelectorAll('[data-filter]').forEach(input=>{const table=document.getElementById(input.dataset.filter);if(table)input.addEventListener('input',()=>{const q=input.value.toLocaleLowerCase();table.querySelectorAll('tbody tr').forEach(r=>{r.hidden=!r.textContent.toLocaleLowerCase().includes(q)})})});
