// Joern exporter: one JSON line per function graph, matching DataHandoff/graphs/shards layout.
import io.shiftleft.semanticcpg.language._
import io.shiftleft.codepropertygraph.generated.nodes._
import java.io.{File, PrintWriter}
import scala.collection.mutable

object Export {
  // same order as DataHandoff/graphs/settings.json
  val NODE_TYPES = List("METHOD","METHOD_PARAMETER_IN","METHOD_PARAMETER_OUT","METHOD_RETURN","BLOCK","CALL",
    "IDENTIFIER","FIELD_IDENTIFIER","LITERAL","LOCAL","CONTROL_STRUCTURE","RETURN","JUMP_TARGET","JUMP_LABEL",
    "MODIFIER","TYPE_REF","METHOD_REF","TYPE_DECL","UNKNOWN","OTHER")
  val EDGE_TYPES = List("AST","CFG","CDG","DDG")
  val RAW_EDGE = Map("AST"->"AST", "CFG"->"CFG", "CDG"->"CDG", "DDG"->"REACHING_DEF")

  def q(s: String): String = {
    val b = new StringBuilder("\"")
    s.foreach { c => c match {
      case '"' => b ++= "\\\""
      case '\\' => b ++= "\\\\"
      case '\n' => b ++= "\\n"
      case '\r' => b ++= "\\r"
      case '\t' => b ++= "\\t"
      case c if c < ' ' => b ++= f"\\u${c.toInt}%04x"
      case c => b += c
    }}
    b += '"'; b.toString
  }
}

@main def main(inputDir: String, out: String, manifest: String, definesFile: String = ""): Unit = {
  import Export._
  val defines = if (definesFile.nonEmpty && new File(definesFile).exists())
    scala.io.Source.fromFile(definesFile).getLines().map(_.trim).filter(_.nonEmpty).toSet else Set.empty[String]
  // manifest: filename \t sample_id \t function_name \t side \t code_lines
  val rows = scala.io.Source.fromFile(manifest).getLines().filter(_.nonEmpty).map { l =>
    val p = l.split("\t"); (p(0), p(1), p(2), p(3), p(4).toInt)
  }.toList
  val cpg = importCpg(inputDir).get
  val pw = new PrintWriter(out)
  val byFile = cpg.method.filterNot(_.isExternal).filterNot(_.name == "<global>").l.groupBy(m => new File(m.filename).getName)
  var written = 0
  rows.foreach { case (fname, sid, fn, side, codeLines) =>
    val ms = byFile.getOrElse(fname, Nil)
    val chosen = ms.filter(_.name == fn) match {
      case Nil => ms
      case xs => xs
    }
    val m = chosen.headOption
    if (m.isEmpty) {
      pw.println(s"""{"sample_id":${q(sid)},"side":${q(side)},"file":${q(fname)},"methods_found":0,"error":"no_method"}""")
    } else {
      val method = m.get
      val ast = method.ast.l
      val idx = mutable.HashMap[String, Int]()
      val nodes = mutable.ArrayBuffer[AstNode]()
      NODE_TYPES.foreach { lab =>
        ast.filter(_.label == lab).foreach { n => idx(n.id.toString) = nodes.size; nodes += n }
      }
      val nameOf = (n: AstNode) => n match {
        case x: Method => x.name
        case x: Call => x.name
        case x: Identifier => x.name
        case x: Local => x.name
        case x: MethodParameterIn => x.name
        case x: MethodParameterOut => x.name
        case x: JumpTarget => x.name
        case x: JumpLabel => x.name
        case x: TypeDecl => x.name
        case _ => ""
      }
      val codeOf = (n: AstNode) => n match {
        case _: Method => ""
        case x: Call => x.code
        case x: Identifier => x.code
        case x: Literal => x.code
        case x: Local => x.code
        case x: MethodParameterIn => x.code
        case x: MethodParameterOut => x.code
        case x: MethodReturn => x.code
        case x: Block => x.code
        case x: ControlStructure => x.code
        case x: Return => x.code
        case x: JumpTarget => x.code
        case x: JumpLabel => x.code
        case x: Modifier => x.code
        case x: TypeRef => x.code
        case x: MethodRef => x.code
        case x: TypeDecl => x.code
        case x: FieldIdentifier => x.code
        case x: Unknown => x.code
        case _ => ""
      }
      val typeOf = (n: AstNode) => n match {
        case _: Method => ""
        case x: Call => x.typeFullName
        case x: Identifier => x.typeFullName
        case x: Literal => x.typeFullName
        case x: Local => x.typeFullName
        case x: MethodParameterIn => x.typeFullName
        case x: MethodParameterOut => x.typeFullName
        case x: MethodReturn => x.typeFullName
        case x: MethodRef => x.typeFullName
        case x: TypeRef => x.typeFullName
        case x: Unknown => x.typeFullName
        case _ => ""
      }
      val lineOf = (n: AstNode) => try { n.lineNumber.getOrElse(-1) } catch { case _: Throwable => -1 }
      val nodeType = nodes.map(n => NODE_TYPES.indexOf(n.label)).toArray
      val src = mutable.ArrayBuffer[Int](); val tgt = mutable.ArrayBuffer[Int](); val et = mutable.ArrayBuffer[Int]()
      val ec = mutable.ArrayBuffer[Int](0,0,0,0)
      nodes.foreach { n =>
        n.outE.foreach { e =>
          val lab = e.label
          val k = RAW_EDGE.collectFirst { case (name, raw) if raw == lab => EDGE_TYPES.indexOf(name) }
          k.foreach { ti =>
            val a = idx.get(n.id.toString); val b = idx.get(e.dst.id.toString)
            if (a.isDefined && b.isDefined) { src += a.get; tgt += b.get; et += ti; ec(ti) += 1 }
          }
        }
      }
      val lines = nodes.map(lineOf)
      val covered = lines.filter(l => l >= 1 && l <= codeLines).distinct.size
      val cov = if (codeLines > 0) covered.toDouble / codeLines else 0.0
      val unknown = nodeType.count(_ == NODE_TYPES.indexOf("UNKNOWN"))
      val maxLine = if (lines.isEmpty) -1 else lines.max
      val reaches = maxLine >= codeLines
      val nameOk = method.name == fn
      val quality = if (cov >= 0.9 && nameOk) "good" else if (cov >= 0.5) "usable_with_gaps" else "poor"
      def arr(xs: Iterable[Int]): String = xs.mkString("[", ",", "]")
      def arrS(xs: Iterable[String]): String = xs.map(q).mkString("[", ",", "]")
      pw.println(
        s"""{"sample_id":${q(sid)},"side":${q(side)},"file":${q(fname)},"function":${q(method.name)},""" +
        s""""methods_found":${ms.size},"name_matches":$nameOk,"reaches_end":$reaches,"unknown_nodes":$unknown,""" +
        s""""code_lines":$codeLines,"line_coverage":${"%.4f".format(cov)},"quality":${q(quality)},""" +
        s""""node_type":${arr(nodeType.toSeq)},"node_line":${arr(lines.toSeq)},""" +
        s""""node_name":${arrS(nodes.map(nameOf))},"node_code":${arrS(nodes.map(codeOf))},""" +
        s""""node_data_type":${arrS(nodes.map(typeOf))},""" +
        s""""edge_source":${arr(src.toSeq)},"edge_target":${arr(tgt.toSeq)},"edge_type":${arr(et.toSeq)},""" +
        s""""edges_AST":${ec(0)},"edges_CFG":${ec(1)},"edges_CDG":${ec(2)},"edges_DDG":${ec(3)}}""")
    }
    written += 1
  }
  pw.close()
  println(s"EXPORTED $written graphs to $out")
}
