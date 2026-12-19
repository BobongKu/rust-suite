// Custom geometry for the Rust Suite monogram. This module is bundled with Three.js.
import {
  ExtrudeGeometry, Group, Mesh, Path, PerspectiveCamera, Scene, ShaderMaterial,
  Shape, WebGLRenderer, PlaneGeometry, AdditiveBlending
} from "three";

function rounded(width, height, r) {
  const p = new Shape();
  const x = width / 2, y = height / 2;
  p.moveTo(-x + r, -y);
  p.lineTo(x - r, -y);
  p.absarc(x - r, -y + r, r, -Math.PI/2, 0);
  p.lineTo(x, y - r);
  p.absarc(x - r, y - r, r, 0, Math.PI/2);
  p.lineTo(-x + r, y);
  p.absarc(-x + r, y - r, r, Math.PI/2, Math.PI);
  p.lineTo(-x, -y + r);
  p.absarc(-x + r, -y + r, r, Math.PI, Math.PI*1.5);
  return p;
}

// The front is sandblasted, the bevels are polished and the rear fins are anodized.
// The lights are modeled as large studio softboxes in reflection space.
const vertexShader = `
varying vec3 vPos, vNormal, vEye;
void main(){
  vPos=position;
  vNormal=normalMatrix*normal;
  vec4 p=modelViewMatrix*vec4(position,1.);
  vEye=-p.xyz;
  gl_Position=projectionMatrix*p;
}`;
const fragmentShader = `
varying vec3 vPos, vNormal, vEye;
uniform float finish;
float hash(vec2 p){
  vec3 f=fract(p.xyx*vec3(.1031,.1030,.0973));
  f+=dot(f,f.yzx+33.33);
  return fract((f.x+f.y)*f.z);
}
float noise(vec2 p){
  vec2 i=floor(p), f=fract(p);
  f=f*f*(3.-2.*f);
  return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y);
}
float gauss(float x){return exp(-x*x);}
void main(){
  vec3 eye=normalize(vEye);
  vec3 N=normalize(vNormal);
  vec2 uv=vPos.xy+vPos.z*vec2(.8,.5);
  float grain=noise(uv*214.)-.5;
  float fleck=noise(uv*112.)-.5;
  float sand=(grain+.6*fleck+.32*(noise(uv*28.)-.5));
  vec3 n=normalize(N+vec3(grain,fleck,0.)*(finish==1.?.082:.025));
  vec3 r=reflect(-eye,n);
  float face=max(0.,dot(n,eye));
  float rim=pow(1.-face,3.);
  float slope=r.x*.56+r.y;
  float key=pow(max(0.,dot(n,normalize(vec3(-.55,.82,.45)))),2.);
  float strip=gauss(8.*(slope-.1))*.52+gauss(23.*(slope-.41))*.9;
  float reflection=.08+max(r.y,0.)*.6+strip+gauss(9.*(r.x-.45))*.42
       +gauss(16.*(r.y+.86))*.52+gauss(30.*(r.x+.91))*.76;
  float spot=exp(-pow(length(uv-vec2(-.67,.86)),2.)*1.2);
  float warm=gauss(4.5*(r.y+.42))*max(0.,r.x);
  vec3 white=vec3(.93,.964,1.);
  vec3 ember=vec3(1.,.29,.052);
  vec3 color=white*reflection;
  if(finish==1.){
    float faceLight=.089+.055*key+.047*reflection+.122*spot+.045*(uv.y-.5*uv.x);
    color=white*(faceLight+sand*(.088+spot*.055)+rim*.21);
    color+=ember*(.055*warm+.025*max(0.,-uv.y));
    float dist=length(vec2(max(abs(uv.x)-.457,0.),uv.y+.573));
    color+=ember*(.17*exp(-dist*11.)+.57*exp(-dist*35.));
  }else if(finish==2.){
    float brush=noise(vec2(uv.x*16.,uv.y*480.))-.5;
    color=white*(.17+.48*face+.21*key+.19*reflection+.07*brush+.045*sand+.18*spot+.08*uv.y);
    color+=vec3(.06,.036,0.)*(1.-uv.y)*face;
  }else if(finish==3.){
    color=white*(.075+.73*reflection+rim*.15+sand*.035)+ember*warm*.25;
  }else if(finish==4.){
    color=mix(vec3(.8,.13,.012),vec3(1.,.52,.115),.4+face*.5+.17*reflection+.1*grain);
  }else if(finish==5.){
    color=white*(.028+.20*reflection+.22*rim+sand*.026)+ember*(.083+.14*warm);
  }else{
    color=white*(.02+reflection*.12+.06*key+sand*.016);
  }
  gl_FragColor=vec4(max(color,vec3(.0)),1.);
}`;

function emblem(){
  const group=new Group();
  const finishes=Array.from({length:6},(_,finish)=>new ShaderMaterial({
    vertexShader, fragmentShader, uniforms:{finish:{value:finish}}
  }));
  function extrude(shape, z, thickness, bevel, top, side=top, y=0){
    const geometry=new ExtrudeGeometry(shape,{
      depth:thickness, bevelEnabled:bevel>0, bevelThickness:bevel,
      bevelSize:bevel, bevelSegments:5, curveSegments:24
    });
    const mesh=new Mesh(geometry,[finishes[top],finishes[side]]);
    mesh.position.set(0,y,z);
    group.add(mesh);
  }
  function plate(w,z,d,b,finish,side=finish){
    extrude(rounded(w,w,.32-(2-w)/2),z,d,b,finish,side);
  }
  plate(1.87,-.32,.32,.018,0);
  plate(1.93,-.34,.054,.035,1,3);
  for(let i=0;i<5;i++)plate(1.945,-.263+i*.036,.011,.006,5);
  plate(1.99,-.077,.044,.006,4);
  plate(1.98,-.029,.011,.007,3);
  plate(1.987,-.006,.125,.009,1,5);
  plate(1.96,.122,.017,.015,3);
  plate(1.93,.154,.012,.012,0);
  plate(1.889,.171,.01,.012,1,3);
  const R=new Shape();
  R.moveTo(-.59,-.295); R.lineTo(-.59,.43); R.lineTo(-.274,.43);
  R.bezierCurveTo(.038,.43,.074,.062,-.118,-.021);
  R.lineTo(.026,-.295); R.lineTo(-.18,-.295); R.lineTo(-.303,-.06);
  R.lineTo(-.406,-.06); R.lineTo(-.406,-.295); R.closePath();
  const hole=new Path();
  hole.moveTo(-.406,.083); hole.lineTo(-.406,.28); hole.lineTo(-.30,.28);
  hole.bezierCurveTo(-.133,.28,-.132,.083,-.30,.083); hole.closePath();
  R.holes.push(hole);
  const S=new Shape();
  S.moveTo(.579,.208);
  S.bezierCurveTo(.569,.36,.47,.447,.31,.447);
  S.bezierCurveTo(.144,.447,.037,.35,.037,.215);
  S.bezierCurveTo(.037,-.054,.412,.05,.412,-.091);
  S.bezierCurveTo(.412,-.19,.209,-.2,.199,-.066);
  S.lineTo(.023,-.066);
  S.bezierCurveTo(.03,-.227,.136,-.312,.304,-.312);
  S.bezierCurveTo(.488,-.312,.601,-.224,.601,-.082);
  S.bezierCurveTo(.601,.192,.224,.117,.224,.225);
  S.bezierCurveTo(.224,.319,.397,.322,.402,.208);
  S.closePath();
  for(const letter of [R,S]){
    extrude(letter,.193,.012,.009,0);
    extrude(letter,.207,.041,.006,2,3);
  }
  extrude(rounded(1.108,.14,.068),.194,.003,.01,0,0,-.573);
  extrude(rounded(1.04,.095,.0475),.201,.025,.011,4,4,-.573);
  const glow=new Mesh(new PlaneGeometry(2.05,.77),new ShaderMaterial({
    transparent:true,blending:AdditiveBlending,depthWrite:false,
    vertexShader:`varying vec2 st;void main(){st=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
    fragmentShader:`varying vec2 st;void main(){vec2 d=abs(st-.5)*vec2(2.05,.77);
      float a=length(vec2(max(d.x-.455,0.),d.y));
      gl_FragColor=vec4(1.,.28,.035,.13*exp(-10.*a)+.32*exp(-26.*a));}`
  }));
  glow.position.set(0,-.573,.246);
  group.add(glow);
  return group;
}

const mount=document.querySelector(".mark-stage");
const hero=document.querySelector(".hero");
const reduce=matchMedia("(prefers-reduced-motion: reduce)");
function attach(){
  const canvas=document.createElement("canvas");
  const context=canvas.getContext("webgl2",{alpha:true,antialias:true,powerPreference:"low-power"});
  if(!context)return;
  const renderer=new WebGLRenderer({canvas,context,alpha:true,antialias:true});
  const scene=new Scene(), model=emblem();
  const camera=new PerspectiveCamera(32,1,.1,50);
  camera.position.set(0,0,5.25);
  scene.add(model);
  const target={x:0,y:0,s:0};
  const pos={...target};
  let frame=0,visible=true;
  function draw(){
    frame=0;
    if(!visible)return;
    let delta=0;
    for(const key of ["x","y","s"]){
      const d=target[key]-pos[key];
      delta+=Math.abs(d);
      pos[key]+=d*(key==="s"?.24:.095);
    }
    const scroll=pos.s;
    model.rotation.set(.205+pos.y*.21-scroll*.62,-.49+pos.x*.38+scroll*1.55,-.115+pos.x*.055+scroll*.18,"YXZ");
    model.position.set(-.04+.046*pos.x,.035-.052*pos.y,scroll*1.55);
    renderer.render(scene,camera);
    if(delta>.002)frame=requestAnimationFrame(draw);
  }
  function queue(){ if(!frame&&visible)frame=requestAnimationFrame(draw); }
  function resize(){
    const n=Math.min(1380,Math.ceil(mount.clientWidth*Math.max(1.35,Math.min(devicePixelRatio,2))));
    if(n>0 && canvas.width!==n)renderer.setSize(n,n,false);
    queue();
  }
  function scroll(){
    visible=window.scrollY<hero.offsetHeight*1.1 && !document.hidden;
    target.s=reduce.matches?0:Math.min(1,window.scrollY/hero.offsetHeight);
    queue();
  }
  function center(){ target.x=target.y=0;queue(); }
  hero.addEventListener("pointermove",e=>{
    if(e.pointerType==="touch" || reduce.matches)return;
    target.x=e.clientX/innerWidth*2-1;
    target.y=e.clientY/innerHeight*2-1;
    queue();
  });
  hero.addEventListener("pointerleave",center);
  window.addEventListener("scroll",scroll,{passive:true});
  window.addEventListener("resize",resize);
  document.addEventListener("visibilitychange",scroll);
  reduce.addEventListener("change",()=>{center();scroll();});
  new ResizeObserver(resize).observe(mount);
  resize();scroll();
  renderer.setAnimationLoop(null);
  canvas.addEventListener("webglcontextlost",()=>{mount.classList.remove("drawn");visible=false;});
  canvas.addEventListener("webglcontextrestored",()=>{scroll();mount.classList.add("drawn");});
  mount.append(canvas);
  requestAnimationFrame(()=>mount.classList.add("drawn"));
}
attach();
