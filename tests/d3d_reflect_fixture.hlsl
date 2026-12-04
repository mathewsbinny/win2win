struct Material {
    float4 color;
    float factor;
};
cbuffer Params : register(b2) {
    Material material;
};
Texture2D diffuse : register(t1);
SamplerState Linear : register(s3);

float4 main(float2 uv : TEXCOORD0) : SV_Target {
    return diffuse.Sample(Linear, uv) * material.color * material.factor;
}
