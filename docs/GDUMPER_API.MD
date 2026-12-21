# GDDumper API

This doc covers the usage of exposed API functions.

For the moment being, the doc isn't complete and features only most useful functions.

## Dumper

- `gd_initDumper(config)`
> Initializes the dumper with the passed config. The script might guess the offsets if passed as `gd_initDumped( {useHardcoded = true} )`

  > Notes:
  > 1. Use `Debug Mode` to log errors/status
  > 2. When called, the script will try to find the SceneTree/root, in case of failure - find and register the root address with a symbol called `pRoot`

- `gd_dumpNodeToAddr( parentMemoryRecord, nodeAddr, doConstantsAsWell )`
> Builds the tree for the specified node into the CE Address List (recursively)
  ```lua
  gd_dumpNodeToAddr(memrec, gd_getDumpedNode( "NodeName" ), false)
  ```

- `gd_dumpAllNodesToAddr()`
> Builds the current root tree into the CE Address List including node members and constants (both recursively)

## Objects

- `gd_getDumpedNode(nodeScriptName)`
> If a node with this nodeScript name was discovered, returns its currently discovered address. The address might be any instance of the script that's attached to the root.

- `gd_getDumpedNodes(nodeScriptName)`
> Queries and returns currently discovered node addresses using the script.
    
    Notes:
    - returns an empty table on no matching instances found.

  ```lua
  for _, nodeAddr in ipairs( gd_getDumpedNodes( 'NPCScript' ) ) do
    print( string.format( 'npc instance: %X', nodeAddr) )
  end
  ```

- `gd_registerNodeOffsets( nodeScriptName, namespace )`
> Registers Variant offsets of the respective nodeScript name as `nodescriptname.healthfield` symbol whose value is the respective offset in the `Vector<Variant> members`.

  > Notes:
  > 1. requires a runtime object with the respective script constructed and present in the root tree
  > 2. Use case: creating consistent address tables in case script members change across versions
  > 3. Specifying namespace doesn't do anything meaningful except for adding `somenamespace.nodescriptname.healthfield` to avoid symbol collisions.
  > 4. Returns `true` when every member has a concrete runtime type across the discovered instances or `false` while at least one remains `NIL` everywhere (groups excluded).

  ```lua
  gd_registerNodeOffsets('Globals') -- then some pointer may feature Globals.isGrounded
  ```

- `gd_node_registerVariantsSelectively`
> Same as `gd_registerNodeOffsets`, but registers specific fields only.

  > Returns the same all-fields-resolved boolean for the selected fields.

  ```lua
  local fields =
  {
    "timeout",
    "isDone",
  }
  gd_node_registerVariantsSelectively( 'Globals', fields )
  ```

- `gd_getObjectName(objectAddr)`
> returns Objects class name

  > Note: be cautious for it calls a virtual method whose index might shift in some versions - the target would just likely crash

- `gd_mono_getObjectFromNode(nodeAddr)`
>returns a mono object address for the respective node address. A script must be attached to the node. Do whatever DotNet Collector API allows you to with it.

- `gd_run_subscribe( callbackName, callback )`
>subscribe a callback to run at the end of each Node Monitor run. Returns the subscriber id.

  ```lua
  gd_run_subscribe( 'OnEndNotification', function() print('shalashaska') end )
  ```

- `gd_run_getSubscriberID(callbackName)`
>returns a subscriber id for the passed callbackName. Check `gd_run_unsubscribe` for usage

- `gd_run_unsubscribe(subID)`
>unsubscribe an existing callback via its subscriber ID

  ```lua
  gd_run_unsubscribe( gd_run_getSubscriberID('OnEndNotification') ) -- no more shalashaska
  ```

- `gd_run_subscribeRegisterNode( nodeName, memrec )`
> Subscribe a node script for offset registration as soon as an instance becomes available. All live instances are checked when resolving runtime Variant types. Passing a memrec is optional.

  > Notes: 
  >1) Fields are registered immediately, but the subscription remains active while any real field is `NIL` in every live instance.
  >2) if a memrec object is passed, it will become activated upon node being registered; if it's a header/group with an address, it will be filled in

  ```lua
  gd_run_subscribeRegisterNode('Globals') -- my field offset symbols will be available as soon as possible
  ```

- `gd_run_subscribeRegisterNodeSelectively( nodeName, variantNameTable, memrec )`
> Same as `gd_run_subscribeRegisterNode`, but only for the selected variants.

  > Notes: 
  >1) No need to unsubscribe manually unless a selected field is expected to remain `NIL` indefinitely
  >2) if a memrec object is passed, it will become activated upon node being registered; if it's a header/group with an address, it will be filled in

  ```lua
  gd_run_subscribeRegisterNodeSelectively( 'Globals' , { 'currentScene' } ) -- only currentScene will be registered
  ```

- `gd_run_subscribeRecompileScript( gdScriptName, fileName, memrec )`
> hot-reloads a GDScript as soon as the Node Monitor finds a node using it

  > Notes:
  >1) The subscription removes itself after the script is recompiled successfully
  >2) If recompilation fails, it remains subscribed and can be removed with `gd_run_unsubscribe`
  >3) If a memrec is passed, it is activated after successful recompilation; an address-bearing group header receives the matching node address

  ```lua
  gd_run_subscribeRecompileScript('scripts.player', 'modified_player.gd')
  ```

- `gd_run_subscribeRevertScript( gdScriptName, memrec )`
> reverts a GDScript as soon as the Node Monitor finds a node using it

  > Notes:
  >1) The subscription removes itself after the script is reverted successfully
  >2) If reverting fails, it remains subscribed and can be removed with `gd_run_unsubscribe`
  >3) If a memrec is passed, it is activated after the revert; an address-bearing group header receives the matching node address

  ```lua
  gd_run_subscribeRevertScript('scripts.player')
  ```

- `gd_run_subscribePatchFunction( gdScriptName, funcName, patchOpcodes, startPos, memrec )`
> patch a function as soon as the Node Monitor finds a node using the requested script. `startPos` is a zero-based opcode index. Returns the subscriber ID and deferred patch handle for `gd_restoreFunctionPatch`

  > Notes:
  >1) The subscription auto-removes after the func is found and patched
  >2) If a memrec is passed, it is activated after patching

  ```lua
  local subId, state = gd_run_subscribePatchFunction( 'scripts.player', '_physics_process', { 0x01 }, 0 )

  -- restore after it fired or cancel while it is still pending
  gd_restoreFunctionPatch( state )
  ```

- `gd_run_subscribeNopFunction( gdScriptName, funcName, memrec )`
> patch the function to return on entry as soon as the function is available. Similar to `gd_run_subscribePatchFunction`

  ```lua
  local subId, state = gd_run_subscribeNopFunction( 'scripts.player', '_process' )
  ```

## Script

- `gd_patchFunction( funcObjAddr, patchOpcodes, startPos )`
> patch function opcodes and return a patch handle to undo the patch. `startPos` is a 0-based opcode index

  ```lua
  local funcAddr = gd_getFunctionFromNode( gd_getDumpedNode('Global'), '_process' )
  local patch = gd_patchFunction( funcAddr, { 0xDEADBEEF }, 0 )

  gd_restoreFunctionPatch(patch) -- restore
  ```

- `gd_nopFunction( funcObjAddr )`
> patch the function to return on entry, returns a patch handle for reversal.

  ```lua
  local patch = gd_nopFunction(funcAddr)
  ```

- `gd_restoreFunctionPatch( patch, options )`
> restore a patch via a handle. Restoration normally refuses overwriting code changed after patching; `{ force = true }` changes behavior

- `gd_restoreAllFunctionPatches( options )`
> restore all patches.

- `gd_getFunctionPatches( funcObjAddr )`
> return active patch handles for 1 function.

- `gd_getFunctionFromNode( nodeAddr, funcName )`
> gets the func from the respective node via its name (example above)

- `gd_getFunctionConstPtr( funcObjAddr, constIndex )`
> returns the runtime address and CE value type of a function constant at the given zero-based index

  ```lua
  local funcAddr = gd_getFunctionFromNode( gd_getDumpedNode('Global'), '_process' )
  local constAddr, ceType = gd_getFunctionConstPtr( funcAddr, 0 )
  ```

- `gd_callFunctionFromNode( nodeAddr, funcName, argTable )`
>Invokes a user-defined script function for the respective node. Note: not every Variant type is implemented

  > arguments to be passed: e.g. { type = 'STRING' , value = 'Oh hi Mark', copy = nil }
  ```lua
  local args =
  {
    { type="FLOAT" , value=100.0 },
  }
  gd_callFunctionFromNode( gd_getDumpedNode('game') , 'checkAccuracy' , args )
  ```

- `gd_callp( objectAddr, methodName, argTable )`
>Invokes a method directly through the object's `Object::callp()` vmethod.

  ```lua
  local returnVariant = gd_callp( gd_getDumpedNode('game'), 'get_name' )
  ```

- `gd_recompileScript(nodeAddr, fileName)`
>Hot-reloads the Script that's attached to the Node (will affect all nodes who are attached to the same script). The new script must be attached to Cheat Engine in `Table->Add File` menu, its name must be passed to the function

  > Notes: 
  >1) Changes might be reverted with `gd_revertScript`
  >2) Do NOT add NEW member variables (globals) to the script unless you hot-reload the respective ScriptInstance(s) subsequently for them to be constructed.
  ```lua
  gd_recompileScript( gd_getDumpedNode('silly_node') , 'new_silly_node.gd' ) -- hotreload the script from the attached file
  ```

- `gd_revertScript(nodeAddr)`
> tries to reverse the changes done to the script by `gd_recompileScript`

- `gd_reloadScriptInstance(nodeAddr)`
> hotreload the ScriptInstance for the respective node address. A script must be attached to it in the first place.

  >_Note: doesn't preserve the ScriptInstance state._
  ```lua
  local nodeAddr = gd_getDumpedNode('silly_node')
  gd_recompileScript( nodeAddr , 'new_silly_node.gd' ) -- hotreload the script from the attached file, new silly has a new member variable so I ...
  gd_reloadScriptInstance( nodeAddr ) -- hot-reload this node's ScriptInstance for members to be constructed
  ```

## Node Monitor Service

- `gd_monitor_pause()` / `gd_monitor_resume()`
> suspends/resumes the service that continuously dispatches threads walking the Node tree.

  > Notes: 
  >1) This service is responsible for discovering nodes with gdscript to enable most API functions
  >2) The service may load the CPU due to myriads of memory reads which would integrate to higher CPU usage as a result
  >3) Control the wait time between these runs with gd_monitor_setCD(newCD)

- `gd_monitor_status()`
> Reports the current run iteration, previous run delta and the amount of hit nodes, e.g. `Runs: 126 Delta: 2 ms (raw 500) Nodes met: 187`

- `gd_monitor_setCD( newMS )`
> sets a wait time between monitor runs, default is 500ms. Increase the wait time when frequent runs aren't necessary.

## Misc

- `gd_printDumped()`
>prints the currently discovered nodes with a Script attached to the Lua Engine output window

- `gd_buildGUI()`
>creates a GDumper menu button if the script doesn't do that automatically - i.e. the target wasn't identified as Godot

  >Note:
  > 1. this menu lets you explore the Scene Tree via CE's Structure Dissector
  > 2. enable `GD Dissector` inside `GDumper` menu, then click `VP Struct` to build a viewport children struct and dissect them automatically.
