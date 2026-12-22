/* Zero-flash Light/Dark theme initializer (runs before first paint) */
(function(){
  try{
    var t = localStorage.getItem('xray_ui_theme');
    if(!t){
      t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
    }
    document.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark');
    var m = document.querySelector('meta[name="theme-color"]');
    if(m) m.setAttribute('content', t === 'light' ? '#f3f6fb' : '#090d16');
  }catch(_){}
})();
