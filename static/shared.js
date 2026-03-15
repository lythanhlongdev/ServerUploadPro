function $(id){return document.getElementById(id)}
function showEl(id){const e=$(id);if(e)e.style.display=''}
function enc(s){return encodeURIComponent(s)}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}

async function api(url,opts={}){
  const h={'Content-Type':'application/json'};
  const res=await fetch(url,Object.assign({headers:h},opts));
  if(!res.ok){const e=await res.json().catch(()=>({detail:res.statusText}));throw new Error(e.detail||res.statusText)}
  return res.json();
}

function toast(msg,type='info'){
  const icons={ok:'✅',err:'❌',warn:'⚠️',info:'ℹ️'};
  const c=$('toasts');if(!c)return;
  const t=document.createElement('div');t.className='toast '+type;
  t.innerHTML=`<span>${icons[type]||'•'}</span><span>${esc(msg)}</span>`;
  c.appendChild(t);setTimeout(()=>t.remove(),4200);
}

function fileIcon(f){
  const m={image:'🖼',video:'🎬',audio:'🎵'};
  const e={'.pdf':'📕','.doc':'📝','.docx':'📝','.ppt':'📊','.pptx':'📊','.xls':'📊','.xlsx':'📊','.zip':'📦','.rar':'📦','.7z':'📦','.txt':'📄','.csv':'📊'};
  return m[f.type]||e[f.ext]||'📄';
}

// Mobile sidebar toggle
function initSidebar(){
  const sidebar=document.querySelector('.sidebar');
  const overlay=document.querySelector('.sb-overlay');
  const ham=document.querySelector('.hamburger');
  if(!sidebar||!ham)return;
  ham.onclick=()=>{sidebar.classList.toggle('open');overlay.classList.toggle('show')};
  overlay.onclick=()=>{sidebar.classList.remove('open');overlay.classList.remove('show')};
}

// Apply server name & logo from /api/info
async function applyBranding(){
  try{
    const d=await api('/api/info');
    // Server URL in footer
    const urlEl=document.querySelector('.sb-url');if(urlEl)urlEl.textContent=d.url;
    // Logo
    const markEl=document.querySelector('.sb-mark');
    if(markEl && d.logo){
      const img=document.createElement('img');
      img.src='/logo';img.className='sb-logoimg';img.alt='logo';
      img.onerror=()=>{}; // fallback to icon
      markEl.replaceWith(img);
    }
    // Server name
    document.querySelectorAll('.sb-name').forEach(el=>{
      el.innerHTML=d.server_name.replace('-','<span>-</span>') || 'LAN Vault';
    });
    // Blocked badge
    if(d.blocked_count>0){
      const b=document.getElementById('blockedBadge');
      if(b){b.style.display='';b.textContent=d.blocked_count}
    }
    return d;
  }catch(e){return null}
}
