import Parser from 'tree-sitter';
import Rust from 'tree-sitter-rust';

async function run() {
  const parser = new Parser();
  parser.setLanguage(Rust);

  const code = `
    #[derive(Accounts)]
    pub struct LogMessage<'info> {
        pub token: AccountInfo<'info>,
        authority: Signer<'info>,
    }
  `;

  const tree = parser.parse(code);
  console.log("✅ AST Root:", tree.rootNode.type);
  
  // Cari semua struct_item
  const structNodes = tree.rootNode.children.filter(n => n.type === 'struct_item');
  console.log(`✅ Ditemukan ${structNodes.length} struct.`);
  
  for (const node of structNodes) {
    const nameNode = node.childForFieldName('name');
    console.log("  - Struct Name:", nameNode ? nameNode.text : 'Unknown');
    
    // Cari field_declaration di dalam struct
    const fieldNodes = node.descendantsOfType('field_declaration');
    for (const field of fieldNodes) {
      console.log("    * Field:", field.text.trim());
    }
  }
}

run().catch(console.error);
