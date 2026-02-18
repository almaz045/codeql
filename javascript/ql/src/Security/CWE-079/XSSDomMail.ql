/**
 * @name DOM-based XSS via untrusted URL navigation
 * @description Detects flows where untrusted data reaches navigation sinks.
 * @kind path-problem
 * @id js/xss-untrusted-navigation
 * @tags security
 * @problem.severity error
 * @precision medium
 */

import javascript
import MyFlow::PathGraph

private module MyConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(CallExpr call |
      (
        call.getCalleeName() = "query" or
        call.getCallee().(PropAccess).getPropertyName() = "query"
      ) and
      source = DataFlow::exprNode(call)
    )
  }

  predicate isSink(DataFlow::Node sink) {
    exists(CallExpr call |
      (
        // window.location.replace() или window.location.assign()
        call.getCalleeName() in ["replace", "assign"] and
        exists(PropAccess loc |
          loc = call.getCallee().(PropAccess).getBase() and
          loc.getPropertyName() = "location" and
          isWindowObject(loc.getBase())
        )
        or
        // window.open()
        call.getCalleeName() = "open" and
        exists(PropAccess openProp |
          openProp = call.getCallee().(PropAccess) and
          isWindowObject(openProp.getBase())
        )
      )
      and call.getNumArgument() > 0 and
      sink = DataFlow::exprNode(call.getArgument(0))
    )
  }

  // Санитайзеры — операции, которые блокируют опасные payload'ы
  predicate isBarrier(DataFlow::Node node) {
    // Promise.reject() — прерывает выполнение цепочки
    // exists(CallExpr call |
    //   call.getCalleeName() = "reject" and
    //   exists(PropAccess prop |
    //     prop = call.getCallee() and
    //     prop.getPropertyName() = "reject"
    //   ) and
    //   node = DataFlow::exprNode(call)
    // )
    // or
    // this.getHostname() — проверяет и возвращает только валидный hostname
    exists(CallExpr call |
      call.getCalleeName() = "getHostname" and
      node = DataFlow::exprNode(call)
    )
    or
    // .includes() на whitelist доменов
    // exists(CallExpr call |
    //   call.getCalleeName() = "includes" and
    //   node = DataFlow::exprNode(call)
    // )
    // or
    // Проверка .protocol
    // exists(PropAccess prop |
    //   prop.getPropertyName() = "protocol" and
    //   node = DataFlow::exprNode(prop)
    // )
    // or
    // new URL() конструктор — выбросит на опасных схемах
    // exists(NewExpr newExpr |
    //   newExpr.getCalleeName() = "URL" and
    //   node = DataFlow::exprNode(newExpr)
    // )
    // or
    // Сравнения с валидными схемами
    exists(BinaryExpr bin |
      bin.getOperator() in ["===", "==", "!==", "!="] and
      (
        bin.getAnOperand().getStringValue() in ["http:", "https:"]
      ) and
      node = DataFlow::exprNode(bin)
    )
  }
}

predicate isWindowObject(Expr expr) {
  // Прямой доступ к window
  exists(GlobalVarAccess gva |
    gva = expr and
    gva.getName() = "window"
  )
  or
  // Через поток данных (алиасы)
  exists(DataFlow::Node node |
    node = DataFlow::exprNode(expr) and
    exists(GlobalVarAccess gva |
      gva = node.asExpr() and
      gva.getName() = "window"
    )
  )
}

module MyFlow = TaintTracking::Global<MyConfig>;

from MyFlow::PathNode source, MyFlow::PathNode sink
where MyFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Untrusted URL flows to navigation sink (potential XSS)"
