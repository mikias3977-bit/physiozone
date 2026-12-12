const json=(v,status=200)=>Response.json(v,{status,headers:{'Cache-Control':'no-store'}});
const fields=['name','description','category','price','old_price','images','stock_status','featured','active'];

async function authorized(r,e){
  if(!e.ADMIN_PASSWORD)return false;
  const h=r.headers.get('Authorization')||'';
  if(!h.startsWith('Basic '))return false;
  let p;
  try{p=atob(h.slice(6))}catch{return false}
  const enc=new TextEncoder();
  const a=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(p)));
  const b=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode('admin:'+e.ADMIN_PASSWORD)));
  return a.reduce((n,v,i)=>n|(v^b[i]),0)===0;
}

function validate(p){
  if(!p||typeof p.name!=='string'||!p.name.trim()||p.name.length>200||typeof p.category!=='string'||!p.category.trim()||p.category.length>100)throw Error('Name and category required');
  for(const k of ['price','old_price'])
    if(p[k]!==null&&(!Number.isFinite(p[k])||p[k]<0))throw Error('Invalid price');
  if(!Array.isArray(p.images)||p.images.length>20||p.images.some(x=>typeof x!=='string'||!/^https:\/\//i.test(x)||x.length>3000))throw Error('Use HTTPS image URLs');
  if(!['unknown','available','soldout','preorder'].includes(p.stock_status))throw Error('Invalid stock status');
  return [p.name.trim(),String(p.description||'').slice(0,5000),p.category.trim(),p.price,p.old_price,JSON.stringify(p.images),p.stock_status,p.featured?1:0,p.active?1:0];
}

export default {
  async fetch(r,e){
    const u=new URL(r.url),p=u.pathname;
    try{
      if(p==='/api/products'&&r.method==='GET'){
        const {results}=await e.DB.prepare('SELECT * FROM products WHERE active=1 ORDER BY featured DESC,id').all();
        return json(results);
      }

      if(p==='/admin'||p==='/admin/'||p==='/admin.html'||p.startsWith('/api/admin/')){
        if(!e.ADMIN_PASSWORD)return new Response('Admin password not configured',{status:503});

        if(!await authorized(r,e))return new Response('Login required',{
          status:401,
          headers:{
            'WWW-Authenticate':'Basic realm="PhysioZone Admin", charset="UTF-8"',
            'Cache-Control':'no-store'
          }
        });

        if(p.startsWith('/api/admin/')){
          if(r.method==='GET'&&p==='/api/admin/products')
            return json((await e.DB.prepare('SELECT * FROM products ORDER BY id').all()).results);

          if(!['POST','PUT'].includes(r.method))
            return json({error:'Method not allowed'},405);

          if(r.headers.get('Origin')!==u.origin||!r.headers.get('Content-Type')?.startsWith('application/json'))
            return json({error:'Invalid origin or content type'},403);

          let vals;
          try{vals=validate(await r.json())}
          catch(err){return json({error:err.message},400)}

          if(r.method==='POST'&&p==='/api/admin/products'){
            await e.DB.prepare('INSERT INTO products ('+fields.join(',')+') VALUES (?,?,?,?,?,?,?,?,?)').bind(...vals).run();
            return json({ok:true},201);
          }

          const m=p.match(/^\/api\/admin\/products\/(\d+)$/);
          if(r.method==='PUT'&&m){
            const result=await e.DB.prepare('UPDATE products SET '+fields.map(f=>f+'=?').join(',')+',updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(...vals,Number(m[1])).run();
            return json({ok:!!result.meta.changes},result.meta.changes?200:404);
          }

          return json({error:'Not found'},404);
        }

        const response=await e.ASSETS.fetch(new Request(new URL('/admin',u),r));

        return new Response(response.body,{
          status:response.status,
          headers:{
            'Content-Type':'text/html; charset=utf-8',
            'Cache-Control':'no-store',
            'X-Frame-Options':'DENY'
          }
        });
      }

      if(p.startsWith('/api/'))return json({error:'Not found'},404);
      return e.ASSETS.fetch(r);

    }catch(err){
      console.error(err);
      return json({error:'Server error'},500);
    }
  }
};
