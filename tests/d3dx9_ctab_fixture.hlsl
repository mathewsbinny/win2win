float4 colors[2];
float4 offset = float4(1, 2, 3, 4);
sampler2D fixtureSampler : register(s3);

float4 main(float2 uv : TEXCOORD0) : COLOR0 {
    return (tex2D(fixtureSampler, uv) + offset) * colors[0] + colors[1];
}
