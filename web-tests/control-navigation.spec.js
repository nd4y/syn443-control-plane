import {test, expect} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const sections=['inventory','invites','sources','draft','layer','telemetry','support'];
async function open(page,request,section,options={}){
 await request.post(origin+'/fixture/reset',{data:{chatEmpty:true,...options}});
 await page.goto(origin+'/#'+section);
 await expect(page.locator('#logout')).toBeEnabled();
}
async function actions(request){
 return (await request.post(origin+'/fixture/state',{data:{}})).json();
}

test('every console button has a label and a bound action, including initially hidden controls',async({page,request})=>{
 await open(page,request,'inventory-title');
 await expect(page.locator('#device-rows tr')).toHaveCount(1);
 const result=await page.evaluate(()=>{
  const buttons=[...document.querySelectorAll('#console-root button')];
  const ids=buttons.map(button=>button.id).filter(Boolean);
  return {
   count:ids.length,
   duplicates:ids.filter((id,i)=>ids.indexOf(id)!==i),
   missing:buttons.filter(button=>{
    const labelled=button.textContent.trim()||button.getAttribute('aria-label')||
     button.getAttribute('aria-labelledby')?.split(/\s+/).every(id=>document.getElementById(id)?.textContent.trim());
    const bound=typeof button.onclick==='function'||(button.type==='submit'&&typeof button.form?.onsubmit==='function');
    return !labelled||!bound;
   }).map(button=>button.id||button.outerHTML.slice(0,100)),
  };
 });
 // Also inspect controls that are revealed only after authorization or reviewing a proposal.
 expect(result.count).toBeGreaterThanOrEqual(132);
 expect(result.duplicates).toEqual([]);
 expect(result.missing).toEqual([]);
 await expect(page.locator('#device-rows button')).toHaveCount(2);
 expect((await actions(request)).operations).toBe(0);
});

test('phone and desktop navigation reach each workspace without losing the active draft',async({page,request})=>{
 const errors=[];
 page.on('pageerror',error=>errors.push(error.message));
 await open(page,request,'draft-title');
 await page.locator('#draft-id').fill('synthetic-unsaved');
 const nav=page.locator('#console-nav');
 for(const width of [320,768,769,1280]){
  await page.setViewportSize({width,height:820});
  for(const name of sections){
   if(width<=768)await page.locator('#console-nav-toggle').click();
   await expect(nav.getByRole('link')).toHaveCount(sections.length);
   await nav.locator('a[href="#'+name+'-title"]').click();
   await expect(page.locator('#'+name+'-title')).toBeFocused();
   await expect(page.locator('#workspace .workspace-page:visible')).toHaveCount(1);
   await expect(nav.locator('a[aria-current="page"]')).toHaveAttribute('href','#'+name+'-title');
   await expect(page.locator('#console-nav-toggle')).toHaveAttribute('aria-expanded','false');
   await expect(page.locator('#console-nav-backdrop')).toBeHidden();
   const geometry=await page.locator('.workspace-page:visible').evaluate(section=>{
    const box=section.querySelector('h1').getBoundingClientRect();
    const header=document.querySelector('.masthead').getBoundingClientRect();
    const actions=[...section.querySelectorAll('.pf-v6-c-button')].filter(el=>
     el.getClientRects().length&&!el.closest('.device-list-scroll'));
    return {
     heading:box.top>=header.bottom-1&&box.bottom<innerHeight,
     overflow:document.documentElement.scrollWidth>innerWidth+1,
     clipped:actions.filter(el=>{
      const rect=el.getBoundingClientRect();
      return rect.left<0||rect.right>innerWidth+1||el.scrollWidth>el.clientWidth+1;
     }).map(el=>el.id||el.textContent.trim()),
    };
   });
   expect(geometry,name+' at '+width).toEqual({heading:true,overflow:false,clipped:[]});
  }
  await page.goBack();
  await expect(page.locator('#telemetry-title')).toBeFocused();
  await page.goForward();
  await expect(page.locator('#support-title')).toBeFocused();
  await expect(page.locator('#draft-id')).toHaveValue('synthetic-unsaved');
 }
 expect(errors).toEqual([]);
 expect((await actions(request)).operations).toBe(0);
});

test('mobile menu dismissal, current section and breakpoint changes leave no blocked content',async({page,request})=>{
 await page.setViewportSize({width:390,height:1150});
 await open(page,request,'draft-title');
 const toggle=page.locator('#console-nav-toggle');
 const current=page.locator('#console-nav a[href="#draft-title"]');
 const backdrop=page.locator('#console-nav-backdrop');
 await toggle.press('Enter');
 await expect(current).toBeFocused();
 await expect(backdrop).toBeVisible();
 await expect(page.locator('.console-content')).toHaveJSProperty('inert',true);
 await page.keyboard.press('Escape');
 await expect(toggle).toBeFocused();
 await expect(backdrop).toBeHidden();
 await toggle.click();
 await page.mouse.click(180,1110);
 await expect(toggle).toBeFocused();
 await expect(backdrop).toBeHidden();
 await expect(page.locator('.console-content')).toHaveJSProperty('inert',false);
 await page.evaluate(()=>window.scrollTo(0,document.documentElement.scrollHeight));
 await toggle.click();
 await current.click();
 await expect(page.locator('#draft-title')).toBeFocused();
 await expect.poll(()=>page.evaluate(()=>scrollY)).toBe(0);
 await toggle.click();
 await page.setViewportSize({width:769,height:480});
 await expect(backdrop).toBeHidden();
 await expect(page.locator('.console-content')).toHaveJSProperty('inert',false);
 await expect(page.locator('#desktop-nav-toggle')).toBeVisible();
 await page.setViewportSize({width:768,height:480});
 await expect(toggle).toHaveAttribute('aria-expanded','false');
 await expect(page.locator('#console-navigation')).toBeHidden();
 await page.locator('#draft-id').fill('synthetic-tokenless');
 expect((await actions(request)).operations).toBe(0);
});

test('phone selecting another device forgets the old link and returns to a usable list',async({page,request})=>{
 await page.setViewportSize({width:360,height:800});
 await open(page,request,'device=device-expired',{devicePages:true});
 const list=page.locator('#devices-disclosure');
 const card=page.locator('#inventory-view');
 await expect(card).toBeVisible();
 await expect(page.locator('#inventory-device')).toHaveValue('device-expired');
 await page.locator('#return-devices').click();
 await expect(list.locator(':scope > summary')).toBeFocused();
 await page.locator('#more-devices').click();
 await expect(page.locator('#device-rows tr')).toHaveCount(33);
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-device')).toHaveValue('device-a');
 await expect(card).toBeFocused();
 await expect(card).toBeInViewport();
 await expect(page).toHaveURL(origin+'/#inventory-title');
 await page.locator('#return-devices').click();
 await expect(list.locator(':scope > summary')).toBeFocused();
 await expect(page.locator('#device-search')).toBeInViewport();
 await page.locator('#device-search').fill('device-a');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(1);
 await page.reload();
 await expect(page.locator('#refresh-devices')).toBeEnabled();
 await expect(page.locator('#inventory-device')).toHaveValue('');
 await expect(card).toBeHidden();
 const state=await actions(request);
 expect(state.calls.filter(action=>action==='configuration.inventory.get')).toHaveLength(2);
 expect(state.operations).toBe(0);
});

test('owner search, profile lookup and source settings move to the requested result',async({page,request})=>{
 await page.setViewportSize({width:360,height:800});
 await open(page,request,'sources-title');
 const owner=page.locator('#owner');
 await owner.fill('synthetic-user');
 await owner.press('Shift+Enter');
 await owner.dispatchEvent('keydown',{key:'Enter',isComposing:true});
 await owner.dispatchEvent('keydown',{key:'Enter',repeat:true});
 expect((await actions(request)).calls).not.toContain('source.list');
 await owner.press('Enter');
 await page.getByRole('button',{name:'Показать профили'}).click();
 await expect(page.locator('#profiles')).toContainText('profile-a');
 await expect(page.locator('#profiles')).toBeFocused();
 await expect(page.locator('#profiles')).toBeInViewport();
 await page.getByRole('button',{name:'Настроить источник'}).click();
 await expect(page.locator('#source-editor-title')).toBeFocused();
 await expect(page.locator('#source-editor-title')).toBeInViewport();
 await expect(page.locator('#source-id')).toHaveValue('source-a');
 const state=await actions(request);
 expect(state.calls.filter(action=>action==='source.list')).toHaveLength(1);
 expect(state.operations).toBe(0);
});
